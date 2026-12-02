# tests/test_data_anchoring_contract.py
from __future__ import annotations

import os
from typing import List, Tuple, NewType

import pytest
from eth_abi.packed import encode_packed
from solcx import compile_files, install_solc
from web3 import Web3, HTTPProvider
from web3.exceptions import ContractLogicError

# ---------------------------------------------------------------------------
#  1. 引入 utils.bn256 BLS 实现
# ---------------------------------------------------------------------------
from src.blocka2a.utils import bn256 as bls

# 类型别名
SecretKey = NewType("SecretKey", int)
Signature = NewType("Signature", Tuple[int, int])

# 与合约保持一致的 DST
DOMAIN = b"DAC"

# ---------------------------------------------------------------------------
#  2. 私钥列表（应对应合约里的硬编码 G2 公钥）
# ---------------------------------------------------------------------------
PRIVATE_KEYS: List[SecretKey] = [
    SecretKey(2833825224628770647255613288651483959178104459000430758204801703807178990217),
    SecretKey(19020176885312313733264572853669371179783749614111895563810414749642828590597),
    SecretKey(17209595577509179005721276854579044608748368966654267456114674148343750200167),
    SecretKey(15552513599869556358546192840299715781861744334503987525011545606),
    SecretKey(8283205931288848621696243456090300950392495072752410166429143470090943695348),
]

# ---------------------------------------------------------------------------
#  3. 辅助函数
# ---------------------------------------------------------------------------
def print_header(title: str) -> None:
    sep = "=" * 76
    print(f"\n{sep}\n// {title.upper()}\n{sep}")

def create_payload(data_hash: bytes, milestone: str) -> bytes:
    """
    构造与合约 abi.encodePacked(bytes32, string, string) 完全一致的字节串:
      encode_packed([data_hash, "|", milestone])
    """
    return encode_packed(
        ["bytes32", "string", "string"],
        [data_hash, "|", milestone]
    )

def serialize_signature(sig: Signature) -> List[int]:
    """
    将 bls.Signature (FQ, FQ) 转成 [x, y] 两元素 Python int 列表，以便传给合约。
    """
    x_fq, y_fq = sig  # sig 来自 bls.sign 返回的 (FQ, FQ)
    # FQ 对象存储在 .n 属性
    return [int(x_fq.n), int(y_fq.n)]

# ---------------------------------------------------------------------------
#  4. Pytest 固定配置
# ---------------------------------------------------------------------------
GANACHE_URL = "http://127.0.0.1:8545"
SOLC_VERSION = "0.8.23"

TEST_DIR     = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(TEST_DIR, "..", ".."))
# CONTRACT_SRC = os.path.join(PROJECT_ROOT, "contracts", "main", "DataAnchoringContract.sol")
# ALLOWED_PATH = [os.path.join(PROJECT_ROOT, "contracts")]
CONTRACT_SRC = "contracts/main/DataAnchoringContract.sol"  # 相对路径
AGC_CONTRACT_SRC = "contracts/main/AgentGovernanceContract.sol"
ALLOWED_PATH = ["contracts"]  # 允许的根目录
OWNER_DID = "did:blocka2a:1111111111"

# ---------------------------------------------------------------------------
#  5. Pytest fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope="session")
def w3():
    print_header("Setup: Connecting to local chain")
    w3 = Web3(HTTPProvider(GANACHE_URL))
    assert w3.is_connected(), "无法连接到本地节点，请确保 Ganache/Anvil 已启动"
    return w3

@pytest.fixture(scope="session")
def owner(w3):
    return w3.eth.accounts[0]

@pytest.fixture(scope="session")
def compiled_contracts():
    print_header(f"Setup: Compiling contracts with solc {SOLC_VERSION}")
    try:
        install_solc(SOLC_VERSION)
    except:
        pass
    compiled_dac = compile_files(
        [CONTRACT_SRC],
        allow_paths=ALLOWED_PATH,
        solc_version=SOLC_VERSION,
        optimize=True,
        optimize_runs=200,
    )
    compiled_agc = compile_files(
        [AGC_CONTRACT_SRC],
        allow_paths=ALLOWED_PATH,
        solc_version=SOLC_VERSION,
        optimize=True,
        optimize_runs=200,
        via_ir=True,
    )
    dac_key = f"{CONTRACT_SRC}:DataAnchoringContract"
    agc_key = f"{AGC_CONTRACT_SRC}:AgentGovernanceContract"
    assert dac_key in compiled_dac, "未找到 DataAnchoringContract 的编译产物"
    assert agc_key in compiled_agc, "未找到 AgentGovernanceContract 的编译产物"
    return compiled_dac[dac_key], compiled_agc[agc_key]

def _format_pk(pk) -> Tuple[int, int, int, int]:
    return (pk[0].coeffs[0].n, pk[0].coeffs[1].n, pk[1].coeffs[0].n, pk[1].coeffs[1].n)

def _register_did(agc, w3, did: str, controller: str, sk: SecretKey, req_sigs: int = 1):
    pk = bls.multiply(bls.G2, sk)
    doc_hash = w3.keccak(text=f"doc-{did}")
    reg_payload = encode_packed(["string", "bytes32", "address"], [did, doc_hash, controller])
    sig = bls.sign(reg_payload, sk, b"AGC-register")
    tx = agc.functions.register(
        did, doc_hash, f"cid-{did}", req_sigs, _format_pk(pk), serialize_signature(sig)
    ).transact({"from": controller})
    w3.eth.wait_for_transaction_receipt(tx)

@pytest.fixture(scope="module")
def agc_and_dac(w3, owner, compiled_contracts):
    compiled_dac, compiled_agc = compiled_contracts
    print_header("Setup: Deploying AGC and DAC")
    oracle_pks = [_format_pk(bls.multiply(bls.G2, sk)) for sk in PRIVATE_KEYS]
    AGC = w3.eth.contract(abi=compiled_agc["abi"], bytecode=compiled_agc["bin"])
    agc_tx = AGC.constructor(oracle_pks).transact({"from": owner})
    agc_addr = w3.eth.wait_for_transaction_receipt(agc_tx)["contractAddress"]
    agc = w3.eth.contract(address=agc_addr, abi=compiled_agc["abi"])

    # Register OWNER_DID under owner
    _register_did(agc, w3, OWNER_DID, owner, PRIVATE_KEYS[0])

    DAC = w3.eth.contract(abi=compiled_dac["abi"], bytecode=compiled_dac["bin"])
    dac_tx = DAC.constructor(agc_addr).transact({"from": owner})
    dac_addr = w3.eth.wait_for_transaction_receipt(dac_tx)["contractAddress"]
    dac = w3.eth.contract(address=dac_addr, abi=compiled_dac["abi"])
    print(f"✅ AGC deployed at {agc_addr}, DAC deployed at {dac_addr}")
    return agc, dac

@pytest.fixture(scope="module")
def dac_contract(agc_and_dac):
    return agc_and_dac[1]

# ---------------------------------------------------------------------------
#  6. 测试用例
# ---------------------------------------------------------------------------
def test_anchor_and_duplicate_guard(dac_contract, owner, w3):
    print_header("Test 1: Anchor & duplicate guard")
    data_hash = b"\xaa" * 32
    cid       = "QmExample"
    expiry    = w3.eth.get_block("latest")["timestamp"] + 3600

    # 首次锚定成功
    tx = dac_contract.functions.anchor(data_hash, cid, expiry, "init", OWNER_DID).transact({"from": owner})
    w3.eth.wait_for_transaction_receipt(tx)

    stored_hash, stored_cid, stored_expiry, stored_status, creator, creator_did = dac_contract.functions.get(data_hash).call()
    assert stored_hash == data_hash
    assert stored_cid == cid
    assert stored_expiry == expiry
    assert stored_status == "init"
    assert creator == owner
    assert creator_did == OWNER_DID

    # 重复锚定应失败
    with pytest.raises(ContractLogicError, match="already anchored"):
        dac_contract.functions.anchor(data_hash, "cid2", expiry + 1, "dup", OWNER_DID).transact({"from": owner})

def test_anchor_rejects_unregistered_did(dac_contract, owner, w3):
    data_hash = b"\xdd" * 32
    expiry    = w3.eth.get_block("latest")["timestamp"] + 3600
    with pytest.raises(ContractLogicError, match="DAC: creator DID not active"):
        dac_contract.functions.anchor(data_hash, "cid-unreg", expiry, "init", "did:blocka2a:9999999999").transact({"from": owner})

def test_anchor_rejects_non_controller(dac_contract, w3):
    attacker  = w3.eth.accounts[2]
    data_hash = b"\xde" * 32
    expiry    = w3.eth.get_block("latest")["timestamp"] + 3600
    with pytest.raises(ContractLogicError, match="DAC: caller is not DID controller"):
        dac_contract.functions.anchor(data_hash, "cid-spoof", expiry, "init", OWNER_DID).transact({"from": attacker})

def test_anchor_rejects_revoked_did(agc_and_dac, w3):
    agc, dac = agc_and_dac
    user = w3.eth.accounts[1]
    revoked_did = "did:blocka2a:2222222222"
    _register_did(agc, w3, revoked_did, user, PRIVATE_KEYS[1], req_sigs=1)

    # Revoke the DID
    entry = agc.functions._didEntries(revoked_did).call()
    revoke_payload = encode_packed(["string", "bytes32", "uint256"], [revoked_did, b"\x00" * 32, entry[1]])
    revoke_sig = serialize_signature(bls.sign(revoke_payload, PRIVATE_KEYS[0], b"AGC-revoke"))
    tx = agc.functions.revoke(revoked_did, revoke_sig, 1).transact({"from": user})
    w3.eth.wait_for_transaction_receipt(tx)

    data_hash = b"\xdf" * 32
    expiry = w3.eth.get_block("latest")["timestamp"] + 3600
    with pytest.raises(ContractLogicError, match="DAC: creator DID not active"):
        dac.functions.anchor(data_hash, "cid-revoked", expiry, "init", revoked_did).transact({"from": user})

def test_update_with_valid_aggregate(dac_contract, owner, w3):
    print_header("Test 2: Valid aggregate update")
    data_hash = b"\xbb" * 32
    expiry    = w3.eth.get_block("latest")["timestamp"] + 3600
    dac_contract.functions.anchor(data_hash, "cid-valid", expiry, "pending", OWNER_DID).transact({"from": owner})

    milestone = "m-verified"
    signer_indices = [0, 1, 2]
    mask = sum(1 << i for i in signer_indices)

    payload = create_payload(data_hash, milestone)
    # 每个 signer 用 bls.sign，内含完整 hash_to_g1
    sigs: List[Signature] = [
        bls.sign(payload, PRIVATE_KEYS[i], DOMAIN) for i in signer_indices
    ]
    agg_sig = bls.aggregate_sigs(sigs)
    agg_ser = serialize_signature(agg_sig)

    # 调用合约 update
    dids = ["did:a", "did:b", "did:c"]
    tx = dac_contract.functions.update(agg_ser, data_hash, milestone, dids, mask) \
        .transact({"from": owner})
    w3.eth.wait_for_transaction_receipt(tx)

    # 验证状态后缀“_verified”
    _, _, _, status, creator, creator_did = dac_contract.functions.get(data_hash).call()
    assert status == milestone + "_verified"
    assert creator == owner
    assert creator_did == OWNER_DID

def test_update_with_invalid_signature(dac_contract, owner, w3):
    print_header("Test 3: Invalid signature rejected")
    data_hash = b"\xcc" * 32
    expiry    = w3.eth.get_block("latest")["timestamp"] + 3600
    dac_contract.functions.anchor(data_hash, "cid-invalid", expiry, "ready", OWNER_DID).transact({"from": owner})

    milestone = "m-fail"
    payload = create_payload(data_hash, milestone)
    # 用索引4私钥签名，但 mask 只选 0 位 → 验证应失败
    bad_sig = bls.sign(payload, PRIVATE_KEYS[4], DOMAIN)
    bad_ser = serialize_signature(bad_sig)
    bad_mask = 1 << 0

    with pytest.raises(ContractLogicError, match="BLS verify failed"):
        dac_contract.functions.update(bad_ser, data_hash, milestone, ["did:bad"], bad_mask) \
            .transact({"from": owner})
