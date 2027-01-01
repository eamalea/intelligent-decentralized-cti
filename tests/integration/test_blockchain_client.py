"""Adaptateur Web3.py contre un vrai nœud Hardhat."""
import pytest

from backend.blockchain.client import BlockchainClient
from backend.errors import BlockchainUnavailable, Conflict, Forbidden, NotFound

HASH = "0x" + "ab" * 32
OTHER = "0x" + "cd" * 32
WEEK = 7 * 24 * 3600


@pytest.fixture
def client(chain_node):
    return BlockchainClient(chain_node.url, chain_node.deployment_file)


def test_submit_vote_finalize_and_reputation(client):
    link = client.submit("A", HASH)
    state = client.report(link["chain_report_id"])
    assert state["report_hash"] == HASH and state["status"] == "PENDING"
    assert [v["organization"] for v in state["votes"]] == ["B", "C"]
    client.vote("B", 1, True)
    client.vote("C", 1, True)
    assert client.report(1)["status"] == "VALIDATED"
    assert {o: d["reputation"] for o, d in client.organizations().items()} == {"A": 55, "B": 52, "C": 52}
    assert [(h["previous"], h["new"], h["reason"]) for h in client.reputation_history("A")] == [
        (50, 55, "REPORT_VALIDATED")]
    assert [(e["event"], e["organization"]) for e in client.report_events(1)] == [
        ("ReportSubmitted", "A"), ("VoteCast", "B"), ("VoteCast", "C"), ("ReportFinalized", None)]


def test_forbidden_votes_and_conflicts(client):
    client.submit("A", HASH)
    with pytest.raises(Forbidden, match="propre rapport"):
        client.vote("A", 1, True)
    client.vote("B", 1, True)
    with pytest.raises(Conflict, match="déjà voté"):
        client.vote("B", 1, False)
    with pytest.raises(Conflict, match="déjà enregistrée"):
        client.submit("A", HASH)
    with pytest.raises(NotFound):
        client.vote("B", 42, True)
    with pytest.raises(NotFound):
        client.report(42)


def test_integrity(client):
    client.submit("A", HASH)
    assert client.verify(1, HASH) is True
    assert client.verify(1, OTHER) is False


def test_private_key_signs_the_transaction(make_node, monkeypatch):
    """Une clé fournie dans .env remplace la signature par le nœud (compte créé pour le test)."""
    import json

    from eth_account import Account
    from web3 import Web3

    client = BlockchainClient(make_node.url, make_node.deployment_file, {"A": Account.create().key.hex()})
    from backend.errors import BlockchainError
    with pytest.raises(BlockchainError, match="ORG_A_PRIVATE_KEY"):
        client.submit("A", HASH)

    # Contrat neuf dont l'organisation A est un compte que le nœud ne connaît pas.
    account = Account.create()
    w3 = Web3(Web3.HTTPProvider(make_node.url))
    deployment = json.loads(make_node.deployment_file.read_text("utf-8"))
    artifact = json.loads((make_node_root() / "CTIValidation.json").read_text("utf-8"))
    admin = deployment["admin"]
    w3.eth.send_transaction({"from": admin, "to": account.address, "value": 10**18})
    tx = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"]).constructor(WEEK).transact({"from": admin})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    contract = w3.eth.contract(address=receipt["contractAddress"], abi=artifact["abi"])
    organizations = {**deployment["organizations"], "A": account.address}
    for address in organizations.values():
        contract.functions.registerOrganization(address).transact({"from": admin})
    deployment |= {"address": receipt["contractAddress"], "organizations": organizations,
                   "deploymentId": Web3.to_hex(receipt["blockHash"]), "blockNumber": receipt["blockNumber"]}
    custom = make_node.deployment_file.with_name("custom.json")
    custom.write_text(json.dumps(deployment), "utf-8")
    signed = BlockchainClient(make_node.url, custom, {"A": account.key.hex()})
    signed.submit("A", HASH)
    assert signed.report(1)["submitter"] == account.address


def make_node_root():
    from backend.config import ROOT

    return ROOT / "blockchain/artifacts/contracts/CTIValidation.sol"


def test_incomplete_vote_can_be_closed_after_the_deadline(make_node):
    client = BlockchainClient(make_node.url, make_node.deployment_file)
    client.submit("A", HASH)
    client.vote("B", 1, True)
    with pytest.raises(Conflict, match="pas encore écoulé"):
        client.finalize("A", 1)
    make_node.increase_time(WEEK + 1)
    with pytest.raises(Conflict, match="dépassé"):
        client.vote("C", 1, True)
    client.finalize("A", 1)
    assert client.report(1)["status"] == "INCOMPLETE"
    assert client.organizations()["C"]["reputation"] == 48


def test_missing_contract_stopped_node_and_restarted_node(make_node, tmp_path):
    with pytest.raises(BlockchainUnavailable, match="non déployé"):
        BlockchainClient(make_node.url, tmp_path / "absent.json").report(1)
    client = BlockchainClient(make_node.url, make_node.deployment_file)
    assert client.health()["available"]
    make_node.stop()
    with pytest.raises(BlockchainUnavailable, match="injoignable"):
        client.report(1)
    make_node.start()
    with pytest.raises(BlockchainUnavailable, match="redémarré"):
        client.report(1)
    assert client.health()["available"] is False
    make_node.deploy()  # pris en compte sans recréer le client
    assert client.health()["available"]
