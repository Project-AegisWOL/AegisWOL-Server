import hashlib
import hmac
import json
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegiswol.protocol import (
    PLAINTEXT_LIMIT,
    REQ_NONCE_MAX,
    AuthError,
    CapacityError,
    DeviceRequest,
    Envelope,
    PollResponse,
    ProtocolError,
    UsedTickets,
    aad,
    b64,
    issue_challenge,
    json_bytes,
    open_envelope,
    parse_json,
    seal_envelope,
    unb64,
    verify_challenge,
)

VECTOR = json.loads(
    (Path(__file__).resolve().parents[1] / "aegiswol-v1-test-vectors.json").read_text("utf-8")
)
CID = VECTOR["client_id"]
KEY = unb64(VECTOR["psk_b64"], 32)
SECRET = unb64(VECTOR["server_secret_b64"], 32)
BOOT = unb64(VECTOR["boot_id_b64"], 16)
TTL = VECTOR["challenge_ttl_seconds"]
NOW = VECTOR["challenge"]["iat"]
REQUEST = VECTOR["c2s"]["envelope"]


@pytest.mark.parametrize(
    "lane,direction,schema,ticket_field",
    [
        ("c2s", "request", DeviceRequest, "challenge"),
        ("s2c", "response", PollResponse, "next_challenge"),
    ],
)
def test_fixed_interop(lane, direction, schema, ticket_field):
    vector = VECTOR[lane]
    ticket = VECTOR[ticket_field]
    jti = unb64(ticket["jti_b64"], 16)
    assert issue_challenge(SECRET, BOOT, CID, ticket["iat"], TTL, jti=jti) == ticket["token"]
    assert verify_challenge(SECRET, BOOT, CID, ticket["token"], ticket["iat"], TTL) == (
        jti,
        ticket["exp"],
    )
    assert ticket["token"].split(".")[0] == ticket["payload_b64"]
    assert b64(aad(CID, "poll", direction)) == vector["aad_b64"]
    envelope = Envelope.model_validate(vector["envelope"])
    plaintext = vector["plaintext_utf8"].encode("utf-8")
    assert (
        seal_envelope(KEY, CID, "poll", direction, plaintext, nonce=unb64(envelope.nonce, 12))
        == vector["envelope"]
    )
    assert open_envelope(KEY, envelope, "poll", direction) == plaintext
    message = schema.model_validate(parse_json(plaintext, PLAINTEXT_LIMIT))
    assert message.req_nonce == VECTOR["req_nonce_b64"]
    assert getattr(message, ticket_field) == ticket["token"]


@pytest.mark.parametrize(
    "change", ["key", "id", "endpoint", "direction", "tag", "cipher", "truncate"]
)
def test_aead_rejects_tampering(change):
    cfg = dict(REQUEST)
    key, operation, direction = KEY, "poll", "request"
    encrypted = bytearray(unb64(cfg["ciphertext"], 17, PLAINTEXT_LIMIT))
    if change == "key":
        key = bytes(32)
    elif change == "id":
        cfg["client_id"] = "home-router-02"
    elif change == "endpoint":
        operation = "report"
    elif change == "direction":
        direction = "response"
    elif change == "tag":
        encrypted[-1] ^= 1
    elif change == "cipher":
        encrypted[0] ^= 1
    else:
        encrypted.pop()
    cfg["ciphertext"] = b64(encrypted)
    with pytest.raises(AuthError, match="invalid_tag"):
        open_envelope(key, Envelope.model_validate(cfg), operation, direction)


@pytest.mark.parametrize(
    "field,value",
    [
        ("nonce", b64(bytes(11))),
        ("nonce", b64(bytes(13))),
        ("ciphertext", "Zh=="),
        ("ciphertext", b64(bytes(16))),
        ("v", True),
        ("v", 2),
        ("v", "1"),
        ("client_id", "foo\n"),
        ("client_id", "A"),
        ("client_id", "a" * 65),
        ("unknown", "field"),
    ],
)
def test_outer_strict(field, value):
    with pytest.raises(ValidationError):
        Envelope.model_validate({**REQUEST, field: value})


@pytest.mark.parametrize(
    "data",
    [
        b"[]",
        b"{}tail",
        b'{"v":1,"v":2}',
        b'{"p":{"v":1,"v":2}}',
        b'{"nan":NaN}',
        b'{"n":Infinity}',
        b'{"n":1e309}',
        b'{"n":-1e309}',
        b'{"n":"\xff"}',
        b'{"n":"\\ud800"}',
        b"\xef\xbb\xbf{}",
        b'{"' + b"a" * PLAINTEXT_LIMIT + b'":1}',
    ],
)
def test_json_strict(data):
    with pytest.raises(ProtocolError):
        parse_json(data, PLAINTEXT_LIMIT)


@pytest.mark.parametrize("data", ["Zh==", "Zg", "Zg==\n", "Zg=_", "Zg====", "éé=="])
def test_canonical_padded_base64(data):
    assert unb64("Zg==", 1) == b"f"
    with pytest.raises(ProtocolError):
        unb64(data, 1)


@pytest.mark.parametrize(
    "change",
    [
        {"v": True},
        {"extra": 5},
        {"exp": NOW},
        {"exp": NOW + TTL + 1},
        {"iat": NOW + 1},
        {"jti": "Zh=="},
        {"jti": b64(bytes(15))},
        {"bid": b64(bytes(15))},
        {"cid": "other-node"},
    ],
)
def test_even_authentic_challenge_claims_are_validated(change):
    claim = json.loads(unb64(VECTOR["challenge"]["payload_b64"], 1, 4096))
    segment = b64(json_bytes({**claim, **change}))
    signature = hmac.new(
        SECRET, b"AEGISWOL1-CHALLENGE\0" + segment.encode(), hashlib.sha256
    ).digest()
    with pytest.raises(AuthError):
        verify_challenge(SECRET, BOOT, CID, segment + "." + b64(signature), NOW, TTL)


def test_challenge_signature_time_and_boot_binding():
    token = VECTOR["challenge"]["token"]
    assert verify_challenge(SECRET, BOOT, CID, token, NOW + TTL - 1, TTL)
    for args in [
        (bytes(32), BOOT, CID, token, NOW, TTL),
        (SECRET, bytes(16), CID, token, NOW, TTL),
        (SECRET, BOOT, "unknown", token, NOW, TTL),
        (SECRET, BOOT, CID, token, NOW + TTL, TTL),
        (SECRET, BOOT, CID, token, NOW - 1, TTL),
        (SECRET, BOOT, CID, token, NOW, TTL + 1),
        (SECRET, BOOT, CID, token + ".extra", NOW, TTL),
    ]:
        with pytest.raises(AuthError):
            verify_challenge(*args)


def test_used_ticket_expiry_grace_and_capacity():
    cache = UsedTickets(1)
    first, second = bytes(16), b"X" * 16
    cache.consume(first, NOW + TTL, NOW)
    with pytest.raises(AuthError):
        cache.consume(first, NOW + TTL, NOW)
    with pytest.raises(CapacityError):
        cache.consume(second, NOW + TTL + 60, NOW + TTL + 4)
    assert cache.entries == {first}
    cache.consume(second, NOW + TTL + 60, NOW + TTL + 5)
    assert cache.entries == {second}
    cache.clean(NOW + TTL + 60 + 5)
    assert not cache.entries and not cache.deadlines


def test_ack_failure_and_opaque_fields_limits():
    message = json.loads(VECTOR["c2s"]["plaintext_utf8"])
    identifier = message["ack_task_ids"][0]
    failure = {"task_id": identifier, "error_code": "udp_send_failed"}
    assert DeviceRequest.model_validate(message)
    for change in [
        {"client_id": CID},
        {"ack_task_ids": [identifier] * 2},
        {"ack_task_ids": [str(uuid4()) for _ in range(65)]},
        {"failures": [dict(failure, task_id=str(uuid4())) for _ in range(65)]},
        {"failures": [failure]},
        {"failures": [dict(failure, error_code="a\nb")]},
        {"challenge": "x" * 4097},
        {"req_nonce": b64(bytes(15))},
        {"req_nonce": b64(bytes(REQ_NONCE_MAX + 1))},
    ]:
        with pytest.raises(ValidationError):
            DeviceRequest.model_validate({**message, **change})


def test_maximum_reply_fits_plaintext_cap():
    challenge = issue_challenge(SECRET, BOOT, "a" * 64, 10**16, 300)
    payload = {
        "v": 1,
        "kind": "poll_response",
        "req_nonce": b64(bytes(REQ_NONCE_MAX)),
        "next_challenge": challenge,
        "ack_received": [str(uuid4()) for _ in range(64)],
        "tasks": [
            {
                "action": "wake",
                "task_id": str(uuid4()),
                "mac": "aa:bb:cc:dd:ee:ff",
                "broadcast_ipv4": "223.255.255.255",
                "port": 65535,
                "execute_within_ms": 300000,
                "attempt": (1 << 63) - 1,
            }
            for _ in range(16)
        ],
    }
    assert PollResponse.model_validate(payload)
    assert len(json_bytes(payload)) <= PLAINTEXT_LIMIT


def test_seal_envelope_rejects_wrong_nonce_size():
    with pytest.raises(ProtocolError, match="invalid nonce size"):
        seal_envelope(KEY, CID, "poll", "request", b"x", nonce=b"short")
