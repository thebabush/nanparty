"""
BLE Mesh Provisioning for Nanlite PavoTube II 6C.

Provisions the device with our own NetKey and AppKey,
giving us full control over the mesh encryption keys.

References:
  - Bluetooth Mesh Profile Specification, Section 5.4 (Provisioning)
  - Bluetooth Mesh Profile Specification, Section 3.8.6 (Key derivation)
"""

import asyncio
import os
import json
import struct
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from bleak import BleakScanner, BleakClient

# ============================================================
# Config
# ============================================================
DEVICE_NAME = "NanGuang"

# Provisioning service UUIDs
PROV_DATA_IN  = "00002adb-0000-1000-8000-00805f9b34fb"
PROV_DATA_OUT = "00002adc-0000-1000-8000-00805f9b34fb"

# Auth service (Feasycom)
AUTH_WRITE = "0000fff2-0000-1000-8000-00805f9b34fb"
AUTH_NOTIFY = "0000fff1-0000-1000-8000-00805f9b34fb"

# Our mesh keys - generate fresh ones
NETKEY = os.urandom(16)
APPKEY = os.urandom(16)
KEY_INDEX = 0x0000
FLAGS = 0x00
IV_INDEX = 0x00000000
UNICAST_ADDR_PROVISIONER = 0x0001
UNICAST_ADDR_DEVICE = 0x0002

KEYS_FILE = "mesh_keys.json"

# Provisioning PDU types
PROV_INVITE       = 0x00
PROV_CAPABILITIES = 0x01
PROV_START        = 0x02
PROV_PUBLIC_KEY   = 0x03
PROV_INPUT_COMP   = 0x04
PROV_CONFIRMATION = 0x05
PROV_RANDOM       = 0x06
PROV_DATA         = 0x07
PROV_COMPLETE     = 0x08
PROV_FAILED       = 0x09

PROV_TYPE_NAMES = {
    0x00: "Invite", 0x01: "Capabilities", 0x02: "Start",
    0x03: "Public Key", 0x04: "Input Complete", 0x05: "Confirmation",
    0x06: "Random", 0x07: "Data", 0x08: "Complete", 0x09: "Failed"
}


# ============================================================
# Crypto helpers (BT Mesh spec Section 3.8.2)
# ============================================================
ZERO_16 = bytes(16)


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    """AES-CMAC per RFC 4493."""
    from Crypto.Hash import CMAC
    from Crypto.Cipher import AES as _AES
    c = CMAC.new(key, ciphermod=_AES)
    c.update(msg)
    return c.digest()


def aes_ecb(key: bytes, data: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


def aes_ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"", mic_len: int = 8) -> bytes:
    cipher = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=mic_len)
    if aad:
        cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return ct + tag


def s1(M: bytes) -> bytes:
    """Salt generation function. s1(M) = AES-CMAC_ZERO(M)"""
    return aes_cmac(ZERO_16, M)


def k1(N: bytes, salt: bytes, P: bytes) -> bytes:
    """Key derivation function k1.
    T = AES-CMAC_salt(N), k1 = AES-CMAC_T(P)"""
    T = aes_cmac(salt, N)
    return aes_cmac(T, P)


def k2(N: bytes, P: bytes):
    """Network key derivation. Returns (NID, EncryptionKey, PrivacyKey).
    Per Mesh Profile Spec 3.8.6.3.2"""
    salt = s1(b"smk2")
    T = aes_cmac(salt, N)
    T0 = b""
    T1 = aes_cmac(T, T0 + P + b"\x01")
    T2 = aes_cmac(T, T1 + P + b"\x02")
    T3 = aes_cmac(T, T2 + P + b"\x03")
    # NID = T1[15] & 0x7F (mod 128)
    nid = T1[15] & 0x7F
    encryption_key = T2
    privacy_key = T3
    return nid, encryption_key, privacy_key


def k4(N: bytes) -> int:
    """Application key ID derivation. Returns AID (6 bits).
    Per Mesh Profile Spec 3.8.6.4"""
    salt = s1(b"smk4")
    T = aes_cmac(salt, N)
    result = aes_cmac(T, b"id6\x01")
    return result[15] & 0x3F


# ============================================================
# Provisioning protocol
# ============================================================
class MeshProvisioner:
    def __init__(self):
        self.rx_queue = asyncio.Queue()
        self.invite_pdu = None
        self.capabilities_pdu = None
        self.start_pdu = None
        self.pub_key_provisioner = None
        self.pub_key_device = None
        self.ecdh_secret = None
        self.random_provisioner = os.urandom(16)
        self.random_device = None
        self.auth_value = bytes(16)  # No OOB = 16 zero bytes

        # Generate ECDH key pair (P-256)
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        pub_nums = self.private_key.public_key().public_numbers()
        # BT Mesh uses raw X,Y coordinates (32 bytes each, big-endian)
        self.pub_key_provisioner = (
            pub_nums.x.to_bytes(32, 'big') +
            pub_nums.y.to_bytes(32, 'big')
        )

    def on_prov_notify(self, sender, data: bytearray):
        """Handle provisioning PDU from device."""
        # Proxy PDU: [SAR+Type(1)] [Provisioning PDU Type(1)] [Params...]
        if len(data) < 2:
            print(f"  ← PROV: too short: {data.hex()}")
            return
        sar_type = data[0]
        msg_type = sar_type & 0x3F
        if msg_type != 0x03:
            print(f"  ← PROV: unexpected msg type {msg_type}: {data.hex()}")
            return
        pdu_type = data[1]
        pdu_params = bytes(data[2:])
        name = PROV_TYPE_NAMES.get(pdu_type, f"0x{pdu_type:02X}")
        print(f"  ← PROV [{name}] [{len(pdu_params)}B]: {pdu_params.hex(' ') if pdu_params else '(empty)'}")
        self.rx_queue.put_nowait((pdu_type, pdu_params))

    async def send_prov(self, client, pdu_type: int, params: bytes):
        """Send a provisioning PDU."""
        # Wrap in proxy PDU: SAR=complete(0x00), Type=Provisioning(0x03)
        proxy_pdu = bytes([0x03, pdu_type]) + params
        name = PROV_TYPE_NAMES.get(pdu_type, f"0x{pdu_type:02X}")
        print(f"  → PROV [{name}] [{len(params)}B]: {params.hex(' ') if params else '(empty)'}")
        await client.write_gatt_char(PROV_DATA_IN, proxy_pdu, response=False)

    async def recv_prov(self, expected_type: int, timeout: float = 10.0) -> bytes:
        """Wait for a specific provisioning PDU type."""
        try:
            pdu_type, params = await asyncio.wait_for(self.rx_queue.get(), timeout=timeout)
        except asyncio.TimeoutError:
            raise TimeoutError(f"Timeout waiting for {PROV_TYPE_NAMES.get(expected_type, '?')}")
        if pdu_type == PROV_FAILED:
            error_codes = {
                0x00: "Prohibited", 0x01: "Invalid PDU", 0x02: "Invalid Format",
                0x03: "Unexpected PDU", 0x04: "Confirmation Failed",
                0x05: "Out of Resources", 0x06: "Decryption Failed",
                0x07: "Unexpected Error", 0x08: "Cannot Assign Addresses",
            }
            err = params[0] if params else 0xFF
            raise RuntimeError(f"Provisioning FAILED: {error_codes.get(err, f'0x{err:02X}')}")
        if pdu_type != expected_type:
            raise RuntimeError(f"Expected {PROV_TYPE_NAMES.get(expected_type)}, got {PROV_TYPE_NAMES.get(pdu_type)}")
        return params

    async def provision(self, client):
        """Run the full provisioning protocol."""

        # Subscribe to provisioning notifications
        await client.start_notify(PROV_DATA_OUT, self.on_prov_notify)
        print("[PROV] Subscribed to provisioning notifications\n")

        # ── Step 1: Invite ──
        print("── Step 1: Invite ──")
        attention_duration = 5  # seconds of attention (light may flash)
        self.invite_pdu = bytes([attention_duration])
        await self.send_prov(client, PROV_INVITE, self.invite_pdu)

        # ── Step 2: Capabilities ──
        print("\n── Step 2: Capabilities ──")
        self.capabilities_pdu = await self.recv_prov(PROV_CAPABILITIES)
        self._parse_capabilities(self.capabilities_pdu)

        # ── Step 3: Start ──
        print("\n── Step 3: Start ──")
        # Algorithm: FIPS P-256 (0x00)
        # Public Key: No OOB (0x00)
        # Auth Method: No OOB (0x00)
        # Auth Action: 0x00
        # Auth Size: 0x00
        self.start_pdu = bytes([0x00, 0x00, 0x00, 0x00, 0x00])
        await self.send_prov(client, PROV_START, self.start_pdu)
        await asyncio.sleep(0.5)

        # ── Step 4: Public Key Exchange ──
        print("\n── Step 4: Public Key Exchange ──")
        # Send our public key
        await self.send_prov(client, PROV_PUBLIC_KEY, self.pub_key_provisioner)
        print(f"    Our pubkey X: {self.pub_key_provisioner[:32].hex()}")
        print(f"    Our pubkey Y: {self.pub_key_provisioner[32:].hex()}")

        # Receive device's public key
        self.pub_key_device = await self.recv_prov(PROV_PUBLIC_KEY)
        print(f"    Dev pubkey X: {self.pub_key_device[:32].hex()}")
        print(f"    Dev pubkey Y: {self.pub_key_device[32:].hex()}")

        # Compute ECDH shared secret
        dev_x = int.from_bytes(self.pub_key_device[:32], 'big')
        dev_y = int.from_bytes(self.pub_key_device[32:64], 'big')
        dev_pub_nums = ec.EllipticCurvePublicNumbers(dev_x, dev_y, ec.SECP256R1())
        dev_pub_key = dev_pub_nums.public_key()
        shared_key = self.private_key.exchange(ec.ECDH(), dev_pub_key)
        self.ecdh_secret = shared_key
        print(f"    ECDH secret:  {self.ecdh_secret.hex()}")

        # ── Step 5: Confirmation ──
        print("\n── Step 5: Confirmation ──")
        # ConfirmationInputs = Invite || Capabilities || Start || PubKeyProvisioner || PubKeyDevice
        conf_inputs = (
            self.invite_pdu +
            self.capabilities_pdu +
            self.start_pdu +
            self.pub_key_provisioner +
            self.pub_key_device
        )
        conf_salt = s1(conf_inputs)
        conf_key = k1(self.ecdh_secret, conf_salt, b"prck")
        print(f"    ConfSalt:     {conf_salt.hex()}")
        print(f"    ConfKey:      {conf_key.hex()}")

        # Our confirmation
        conf_provisioner = aes_cmac(conf_key, self.random_provisioner + self.auth_value)
        print(f"    Our Random:   {self.random_provisioner.hex()}")
        print(f"    Our Confirm:  {conf_provisioner.hex()}")
        await self.send_prov(client, PROV_CONFIRMATION, conf_provisioner)

        # Device's confirmation
        conf_device = await self.recv_prov(PROV_CONFIRMATION)
        print(f"    Dev Confirm:  {conf_device.hex()}")

        # ── Step 6: Random Exchange ──
        print("\n── Step 6: Random Exchange ──")
        await self.send_prov(client, PROV_RANDOM, self.random_provisioner)

        self.random_device = await self.recv_prov(PROV_RANDOM)
        print(f"    Dev Random:   {self.random_device.hex()}")

        # Verify device's confirmation
        conf_device_check = aes_cmac(conf_key, self.random_device + self.auth_value)
        if conf_device_check != conf_device:
            raise RuntimeError("Device confirmation mismatch!")
        print("    ✓ Device confirmation verified!")

        # ── Step 7: Provisioning Data ──
        print("\n── Step 7: Provisioning Data ──")
        prov_salt = s1(conf_salt + self.random_provisioner + self.random_device)
        session_key = k1(self.ecdh_secret, prov_salt, b"prsk")
        session_nonce = k1(self.ecdh_secret, prov_salt, b"prsn")[3:16]  # 13 bytes
        print(f"    ProvSalt:     {prov_salt.hex()}")
        print(f"    SessionKey:   {session_key.hex()}")
        print(f"    SessionNonce: {session_nonce.hex()}")

        # Provisioning data: NetKey(16) + KeyIndex(2) + Flags(1) + IVIndex(4) + UnicastAddr(2) = 25 bytes
        prov_data = (
            NETKEY +
            struct.pack(">H", KEY_INDEX) +
            bytes([FLAGS]) +
            struct.pack(">I", IV_INDEX) +
            struct.pack(">H", UNICAST_ADDR_DEVICE)
        )
        print(f"    ProvData:     {prov_data.hex()}")
        print(f"    NetKey:       {NETKEY.hex()}")
        print(f"    UnicastAddr:  0x{UNICAST_ADDR_DEVICE:04X}")

        # Encrypt with AES-CCM (MIC = 8 bytes)
        encrypted_data = aes_ccm_encrypt(session_key, session_nonce, prov_data, mic_len=8)
        await self.send_prov(client, PROV_DATA, encrypted_data)

        # ── Step 8: Complete ──
        print("\n── Step 8: Complete ──")
        await self.recv_prov(PROV_COMPLETE, timeout=10)
        print("    ✓ PROVISIONING COMPLETE!")

        # Derive mesh keys from our NetKey
        nid, enc_key, priv_key = k2(NETKEY, b"\x00")
        aid = k4(APPKEY)

        keys = {
            "netkey": NETKEY.hex(),
            "appkey": APPKEY.hex(),
            "nid": nid,
            "encryption_key": enc_key.hex(),
            "privacy_key": priv_key.hex(),
            "aid": aid,
            "iv_index": IV_INDEX,
            "src_addr": UNICAST_ADDR_PROVISIONER,
            "dst_addr": UNICAST_ADDR_DEVICE,
            "device_name": DEVICE_NAME,
        }

        with open(KEYS_FILE, "w") as f:
            json.dump(keys, f, indent=2)
        print(f"\n    Keys saved to {KEYS_FILE}")
        print(f"    NID:           0x{nid:02X}")
        print(f"    EncryptionKey: {enc_key.hex()}")
        print(f"    PrivacyKey:    {priv_key.hex()}")
        print(f"    AID:           0x{aid:02X}")

        return keys

    def _parse_capabilities(self, data: bytes):
        """Parse and display provisioning capabilities."""
        if len(data) < 11:
            print(f"    Capabilities too short ({len(data)}B): {data.hex()}")
            return
        num_elements = data[0]
        algorithms = struct.unpack(">H", data[1:3])[0]
        pub_key_type = data[3]
        static_oob = data[4]
        output_oob_size = data[5]
        output_oob_action = struct.unpack(">H", data[6:8])[0]
        input_oob_size = data[8]
        input_oob_action = struct.unpack(">H", data[9:11])[0]
        print(f"    Elements:         {num_elements}")
        print(f"    Algorithms:       0x{algorithms:04X} ({'P256' if algorithms & 1 else '?'})")
        print(f"    Public Key Type:  0x{pub_key_type:02X} ({'No OOB' if pub_key_type == 0 else 'OOB available'})")
        print(f"    Static OOB:       0x{static_oob:02X}")
        print(f"    Output OOB Size:  {output_oob_size}")
        print(f"    Output OOB Act:   0x{output_oob_action:04X}")
        print(f"    Input OOB Size:   {input_oob_size}")
        print(f"    Input OOB Act:    0x{input_oob_action:04X}")


async def main():
    print("=" * 60)
    print("  Nanlite PavoTube II 6C — Mesh Provisioning")
    print("=" * 60)

    print(f"\nScanning for {DEVICE_NAME}...")
    device = await BleakScanner.find_device_by_name(DEVICE_NAME, timeout=10)
    if not device:
        print("Device not found!")
        return

    print(f"Connecting to {device.address}...")
    async with BleakClient(device.address) as client:
        print(f"Connected! MTU: {client.mtu_size}\n")

        # Feasycom auth first
        print("── Feasycom Auth ──")
        await client.start_notify(AUTH_NOTIFY, lambda s, d: print(f"  ← [auth] {d.hex()} ({d.decode('ascii', errors='replace')})"))
        await client.write_gatt_char(AUTH_WRITE, b"$FSCCMD001$\r\n", response=False)
        await asyncio.sleep(1)
        print()

        # Provision
        provisioner = MeshProvisioner()
        keys = await provisioner.provision(client)

        print("\n" + "=" * 60)
        print("  DONE! Device provisioned with our keys.")
        print(f"  Keys saved to: {KEYS_FILE}")
        print("  Next step: Run the controller to send commands.")
        print("=" * 60)


if __name__ == "__main__":
    asyncio.run(main())
