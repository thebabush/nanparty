"""
Controller v2: Fix AppKey issue + decode Composition Data for correct model ID.
"""

import asyncio
import json
import os
import struct
from Crypto.Cipher import AES
from Crypto.Hash import CMAC
from bleak import BleakScanner, BleakClient

KEYS_FILE = os.path.join(os.path.dirname(__file__), "mesh_keys.json")
with open(KEYS_FILE) as f:
    KEYS = json.load(f)

NID = KEYS["nid"]
ENCRYPTION_KEY = bytes.fromhex(KEYS["encryption_key"])
PRIVACY_KEY = bytes.fromhex(KEYS["privacy_key"])
NETKEY = bytes.fromhex(KEYS["netkey"])
APPKEY = bytes.fromhex(KEYS["appkey"])
DEVICE_KEY = bytes.fromhex(KEYS["device_key"])
AID = KEYS["aid"]
IV_INDEX = KEYS["iv_index"]
SRC_ADDR = KEYS["src_addr"]
DST_ADDR = KEYS["dst_addr"]

MESH_IN  = "00002add-0000-1000-8000-00805f9b34fb"
MESH_OUT = "00002ade-0000-1000-8000-00805f9b34fb"
AUTH_WRITE = "0000fff2-0000-1000-8000-00805f9b34fb"
AUTH_NOTIFY = "0000fff1-0000-1000-8000-00805f9b34fb"

VENDOR_OPCODE = bytes([0xC1]) + struct.pack("<H", 0x1111)

SEQ_FILE = os.path.join(os.path.dirname(__file__), ".mesh_seq")

def _load_seq():
    try:
        with open(SEQ_FILE) as f:
            return json.load(f)["seq"]
    except:
        return 100

def _save_seq(seq):
    with open(SEQ_FILE, "w") as f:
        json.dump({"seq": seq}, f)

SEQ = _load_seq()
RCODE = 0

def next_seq():
    global SEQ
    SEQ += 1
    _save_seq(SEQ)
    return SEQ

def next_rcode():
    global RCODE
    rc = RCODE
    RCODE = (RCODE + 1) & 0x07
    return rc


# ============================================================
# Crypto
# ============================================================
def aes_cmac(key, msg):
    c = CMAC.new(key, ciphermod=AES)
    c.update(msg)
    return c.digest()

def aes_ecb(key, data):
    return AES.new(key, AES.MODE_ECB).encrypt(data)

def aes_ccm_encrypt(key, nonce, pt, mic_len=4):
    c = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=mic_len)
    ct, tag = c.encrypt_and_digest(pt)
    return ct + tag

def aes_ccm_decrypt(key, nonce, ct_tag, mic_len=4):
    ct, tag = ct_tag[:-mic_len], ct_tag[-mic_len:]
    c = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=mic_len)
    return c.decrypt_and_verify(ct, tag)


def encrypt_upper(key, nonce_type, seq, src, dst, access_pdu, szmic=0):
    mic_len = 8 if szmic else 4
    nonce = struct.pack("!BB", nonce_type, szmic << 7) + \
            struct.pack("!I", seq)[1:] + struct.pack("!HH", src, dst) + \
            struct.pack("!I", IV_INDEX)
    return aes_ccm_encrypt(key, nonce, access_pdu, mic_len)


def decrypt_upper(key, nonce_type, seq, src, dst, upper, szmic=0):
    mic_len = 8 if szmic else 4
    nonce = struct.pack("!BB", nonce_type, szmic << 7) + \
            struct.pack("!I", seq)[1:] + struct.pack("!HH", src, dst) + \
            struct.pack("!I", IV_INDEX)
    return aes_ccm_decrypt(key, nonce, upper, mic_len)


def encrypt_network(ctl, ttl, seq, src, dst, lower):
    ctl_ttl = ((ctl & 1) << 7) | (ttl & 0x7F)
    nonce = struct.pack("!BB", 0x00, ctl_ttl) + struct.pack("!I", seq)[1:] + \
            struct.pack("!H", src) + b'\x00\x00' + struct.pack("!I", IV_INDEX)
    pt = struct.pack("!H", dst) + lower
    mic_len = 8 if ctl else 4
    encrypted = aes_ccm_encrypt(ENCRYPTION_KEY, nonce, pt, mic_len)
    # Obfuscate
    pecb_in = b'\x00\x00\x00\x00\x00' + struct.pack("!I", IV_INDEX) + encrypted[0:7]
    pecb = aes_ecb(PRIVACY_KEY, pecb_in)
    hdr = bytes([ctl_ttl]) + struct.pack("!I", seq)[1:] + struct.pack("!H", src)
    obf = bytes(a ^ b for a, b in zip(hdr, pecb[:6]))
    ivi_nid = ((IV_INDEX & 1) << 7) | (NID & 0x7F)
    return bytes([ivi_nid]) + obf + encrypted


def decrypt_network(net_pdu):
    ivi_nid = net_pdu[0]
    if (ivi_nid & 0x7F) != NID:
        return None
    obf = net_pdu[1:7]
    encrypted = net_pdu[7:]
    pecb_in = b'\x00\x00\x00\x00\x00' + struct.pack("!I", IV_INDEX) + encrypted[0:7]
    pecb = aes_ecb(PRIVACY_KEY, pecb_in)
    hdr = bytes(a ^ b for a, b in zip(obf, pecb[:6]))
    ctl_ttl = hdr[0]
    ctl = (ctl_ttl >> 7) & 1
    ttl = ctl_ttl & 0x7F
    seq = int.from_bytes(hdr[1:4], 'big')
    src = int.from_bytes(hdr[4:6], 'big')
    mic_len = 8 if ctl else 4
    nonce = struct.pack("!BB", 0x00, ctl_ttl) + hdr[1:4] + struct.pack("!H", src) + \
            b'\x00\x00' + struct.pack("!I", IV_INDEX)
    try:
        pt = aes_ccm_decrypt(ENCRYPTION_KEY, nonce, encrypted, mic_len)
        dst = int.from_bytes(pt[0:2], 'big')
        return {'ctl': ctl, 'ttl': ttl, 'seq': seq, 'src': src, 'dst': dst, 'lower': pt[2:]}
    except:
        return None


# ============================================================
# PDU builders
# ============================================================
def proxy_pdu(net_pdu, msg_type=0x00):
    return bytes([msg_type & 0x3F]) + net_pdu


def send_unsegmented(access_pdu, use_devkey=False):
    seq = next_seq()
    if use_devkey:
        upper = encrypt_upper(DEVICE_KEY, 0x02, seq, SRC_ADDR, DST_ADDR, access_pdu)
        first = 0x00  # SEG=0, AKF=0, AID=0
    else:
        upper = encrypt_upper(APPKEY, 0x01, seq, SRC_ADDR, DST_ADDR, access_pdu)
        first = (1 << 6) | (AID & 0x3F)  # SEG=0, AKF=1, AID
    lower = bytes([first]) + upper
    net = encrypt_network(0, 5, seq, SRC_ADDR, DST_ADDR, lower)
    return proxy_pdu(net)


def send_segmented(access_pdu, use_devkey=False):
    seq = next_seq()
    if use_devkey:
        upper = encrypt_upper(DEVICE_KEY, 0x02, seq, SRC_ADDR, DST_ADDR, access_pdu)
        akf_aid = 0x80  # SEG=1, AKF=0, AID=0
    else:
        upper = encrypt_upper(APPKEY, 0x01, seq, SRC_ADDR, DST_ADDR, access_pdu)
        akf_aid = 0x80 | (1 << 6) | (AID & 0x3F)

    if len(upper) <= 15:
        # Fits unsegmented after all
        if use_devkey:
            first = 0x00
        else:
            first = (1 << 6) | (AID & 0x3F)
        lower = bytes([first]) + upper
        net = encrypt_network(0, 5, seq, SRC_ADDR, DST_ADDR, lower)
        return [proxy_pdu(net)]

    seg_max = 12
    chunks = [upper[i:i+seg_max] for i in range(0, len(upper), seg_max)]
    seg_n = len(chunks) - 1
    seq_zero = seq & 0x1FFF
    pdus = []
    for seg_o, chunk in enumerate(chunks):
        s = seq if seg_o == 0 else next_seq()
        hdr_bits = (0 << 23) | (seq_zero << 10) | (seg_o << 5) | seg_n
        hdr_bytes = struct.pack("!I", hdr_bits)[1:]
        lower = bytes([akf_aid]) + hdr_bytes + chunk
        net = encrypt_network(0, 5, s, SRC_ADDR, DST_ADDR, lower)
        pdus.append(proxy_pdu(net))
    return pdus


# ============================================================
# Segmented message reassembly
# ============================================================
class SegmentAssembler:
    def __init__(self):
        self.segments = {}  # (src, seq_zero) → {seg_o: data, ...}
        self.meta = {}      # (src, seq_zero) → {seg_n, seq, src, dst, akf, aid}

    def process(self, net_result):
        lt = net_result['lower']
        if not lt:
            return None

        seg = (lt[0] >> 7) & 1
        akf = (lt[0] >> 6) & 1

        if not seg:
            # Unsegmented
            upper = lt[1:]
            return self._decrypt_access(akf, net_result['seq'], net_result['src'],
                                        net_result['dst'], upper)

        # Segmented
        hdr_24 = int.from_bytes(lt[1:4], 'big')
        szmic = (hdr_24 >> 23) & 1
        seq_zero = (hdr_24 >> 10) & 0x1FFF
        seg_o = (hdr_24 >> 5) & 0x1F
        seg_n = hdr_24 & 0x1F
        seg_data = lt[4:]

        key = (net_result['src'], seq_zero)
        if key not in self.segments:
            self.segments[key] = {}
            self.meta[key] = {
                'seg_n': seg_n, 'seq': net_result['seq'],
                'src': net_result['src'], 'dst': net_result['dst'],
                'akf': akf, 'szmic': szmic
            }
        self.segments[key][seg_o] = seg_data

        # Check if complete
        if len(self.segments[key]) == seg_n + 1:
            # Reassemble
            upper = b""
            for i in range(seg_n + 1):
                upper += self.segments[key][i]
            meta = self.meta[key]
            del self.segments[key]
            del self.meta[key]
            return self._decrypt_access(meta['akf'], meta['seq'], meta['src'],
                                        meta['dst'], upper, meta['szmic'])
        return None  # not complete yet

    def _decrypt_access(self, akf, seq, src, dst, upper, szmic=0):
        if akf:
            key, nt = APPKEY, 0x01
        else:
            key, nt = DEVICE_KEY, 0x02
        try:
            access = decrypt_upper(key, nt, seq, src, dst, upper, szmic)
            return access
        except Exception as e:
            return None


# ============================================================
# Composition Data parser
# ============================================================
def parse_composition_data(data):
    """Parse Composition Data Page 0."""
    if len(data) < 10:
        print(f"    Composition too short: {data.hex()}")
        return

    cid = struct.unpack("<H", data[0:2])[0]
    pid = struct.unpack("<H", data[2:4])[0]
    vid = struct.unpack("<H", data[4:6])[0]
    crpl = struct.unpack("<H", data[6:8])[0]
    features = struct.unpack("<H", data[8:10])[0]

    print(f"    Company ID:  0x{cid:04X}")
    print(f"    Product ID:  0x{pid:04X}")
    print(f"    Version ID:  0x{vid:04X}")
    print(f"    CRPL:        {crpl}")
    print(f"    Features:    0x{features:04X} (relay={'Y' if features&1 else 'N'}, "
          f"proxy={'Y' if features&2 else 'N'}, friend={'Y' if features&4 else 'N'}, "
          f"lpn={'Y' if features&8 else 'N'})")

    offset = 10
    elem_idx = 0
    while offset < len(data):
        if offset + 4 > len(data):
            break
        loc = struct.unpack("<H", data[offset:offset+2])[0]
        num_s = data[offset+2]
        num_v = data[offset+3]
        offset += 4
        print(f"    Element {elem_idx}: loc=0x{loc:04X}, {num_s} SIG models, {num_v} vendor models")

        for i in range(num_s):
            if offset + 2 > len(data):
                break
            mid = struct.unpack("<H", data[offset:offset+2])[0]
            offset += 2
            model_names = {
                0x0000: "Config Server", 0x0001: "Config Client",
                0x0002: "Health Server", 0x0003: "Health Client",
                0x1000: "Generic OnOff Server", 0x1001: "Generic OnOff Client",
                0x1002: "Generic Level Server", 0x1003: "Generic Level Client",
                0x1300: "Light Lightness Server", 0x1301: "Light Lightness Setup",
                0x1303: "Light CTL Server", 0x1304: "Light CTL Setup",
                0x1307: "Light HSL Server", 0x1308: "Light HSL Setup",
            }
            name = model_names.get(mid, "")
            print(f"      SIG Model: 0x{mid:04X} {name}")

        for i in range(num_v):
            if offset + 4 > len(data):
                break
            vcid = struct.unpack("<H", data[offset:offset+2])[0]
            vmid = struct.unpack("<H", data[offset+2:offset+4])[0]
            offset += 4
            print(f"      Vendor Model: CID=0x{vcid:04X} MID=0x{vmid:04X}")

        elem_idx += 1


# ============================================================
# Main
# ============================================================
async def main():
    print("=" * 60)
    print("  PavoTube II 6C — Controller v2")
    print("=" * 60)
    print(f"  NID=0x{NID:02X}  AID=0x{AID:02X}  SEQ={SEQ}\n")

    device = await BleakScanner.find_device_by_name("NanGuang", timeout=10)
    if not device:
        print("Not found!")
        return

    async with BleakClient(device.address) as client:
        print(f"Connected! MTU: {client.mtu_size}\n")

        # Auth
        auth_done = asyncio.Event()
        await client.start_notify(AUTH_NOTIFY, lambda s, d: (print(f"  [auth] {d.decode('ascii','replace')}"), auth_done.set()))
        await client.write_gatt_char(AUTH_WRITE, b"$FSCCMD001$\r\n", response=False)
        try:
            await asyncio.wait_for(auth_done.wait(), 3)
        except asyncio.TimeoutError:
            pass
        print()

        # Mesh proxy
        assembler = SegmentAssembler()
        access_results = []

        def on_mesh(sender, data: bytearray):
            msg_type = data[0] & 0x3F
            if msg_type == 0x01:
                print(f"  [beacon] {data[1:].hex()}")
                return
            if msg_type != 0x00:
                print(f"  [mesh type={msg_type}] {data.hex()}")
                return
            result = decrypt_network(data[1:])
            if not result:
                return
            access = assembler.process(result)
            if access is not None:
                access_results.append(access)
                print(f"  [access] opcode={access[0]:02X} len={len(access)}: {access.hex()}")

        await client.start_notify(MESH_OUT, on_mesh)
        await asyncio.sleep(2)

        async def send_and_wait(pdus, label, wait=3):
            access_results.clear()
            print(f"\n── {label} ──")
            if isinstance(pdus, bytes):
                pdus = [pdus]
            for i, pdu in enumerate(pdus):
                print(f"  → seg[{i}] ({len(pdu)}B)")
                await client.write_gatt_char(MESH_IN, pdu, response=False)
                await asyncio.sleep(0.1)
            await asyncio.sleep(wait)
            return list(access_results)

        # ── Step 1: Delete existing AppKey at index 0 ──
        # Config AppKey Delete: opcode 0x8000
        # Params: NetKeyIndex+AppKeyIndex (3 bytes packed) = 00 00 00
        del_access = struct.pack(">H", 0x8000) + bytes([0x00, 0x00, 0x00])
        results = await send_and_wait(send_unsegmented(del_access, use_devkey=True),
                                       "Config AppKey Delete (idx 0)")
        for r in results:
            if len(r) >= 4 and r[0] == 0x80 and r[1] == 0x03:
                status = r[2]
                print(f"    Status: 0x{status:02X} ({'OK' if status == 0 else 'Error'})")

        # ── Step 2: Add our AppKey ──
        add_access = bytes([0x00]) + bytes([0x00, 0x00, 0x00]) + APPKEY
        results = await send_and_wait(send_segmented(add_access, use_devkey=True),
                                       "Config AppKey Add (our key)")
        for r in results:
            if len(r) >= 4 and r[0] == 0x80 and r[1] == 0x03:
                status = r[2]
                print(f"    Status: 0x{status:02X} ({'OK' if status == 0 else 'Error'})")

        # ── Step 3: Get Composition Data ──
        comp_access = struct.pack(">H", 0x8008) + bytes([0x00])
        results = await send_and_wait(send_unsegmented(comp_access, use_devkey=True),
                                       "Config Composition Data Get", wait=5)
        for r in results:
            if r[0] == 0x02:  # Composition Data Status opcode
                page = r[1]
                print(f"    Page: {page}")
                parse_composition_data(r[2:])

        # ── Step 4: Model App Bind (will use correct model ID from above) ──
        # Try binding to common vendor model IDs
        vendor_models_to_try = [
            (0x1111, 0x0000),
            (0x1111, 0x0001),
            (0x1111, 0x0002),
        ]
        for cid, mid in vendor_models_to_try:
            bind_access = struct.pack(">H", 0x803D) + \
                          struct.pack("<H", DST_ADDR) + \
                          struct.pack("<H", 0x0000) + \
                          struct.pack("<HH", cid, mid)
            results = await send_and_wait(
                send_unsegmented(bind_access, use_devkey=True),
                f"Model App Bind CID=0x{cid:04X} MID=0x{mid:04X}", wait=2)
            for r in results:
                if len(r) >= 2 and r[0] == 0x80 and r[1] == 0x3E:
                    status = r[2]
                    status_names = {0: "Success", 2: "Invalid Model", 3: "Invalid AppKey",
                                    6: "Already Bound"}
                    print(f"    Status: 0x{status:02X} ({status_names.get(status, '?')})")
                    if status == 0:
                        print(f"    ✓ Bound! CID=0x{cid:04X} MID=0x{mid:04X}")

        # Also try binding SIG models that might be present
        sig_models_to_try = [0x1000, 0x1002, 0x1300, 0x1303, 0x1307]
        for mid in sig_models_to_try:
            bind_access = struct.pack(">H", 0x803D) + \
                          struct.pack("<H", DST_ADDR) + \
                          struct.pack("<H", 0x0000) + \
                          struct.pack("<H", mid)
            results = await send_and_wait(
                send_unsegmented(bind_access, use_devkey=True),
                f"Model App Bind SIG 0x{mid:04X}", wait=1)
            for r in results:
                if len(r) >= 2 and r[0] == 0x80 and r[1] == 0x3E:
                    status = r[2]
                    if status == 0:
                        print(f"    ✓ Bound SIG model 0x{mid:04X}!")

        # ── Step 5: Try light commands ──
        print("\n" + "=" * 60)
        print("  TRYING LIGHT COMMANDS — WATCH THE LIGHT!")
        print("=" * 60)

        # Query
        rc = next_rcode()
        params = struct.pack("!BBBBHH", rc, 0x01, 0x0C, 0x00, 0, 0)
        await send_and_wait(build_vendor_cmd(params), "Query Status")

        # Brightness 100%
        rc = next_rcode()
        params = struct.pack("!BBBBHH", rc, 0x20, 0x01, 0x01, 100, 0x0001)
        await send_and_wait(build_vendor_cmd(params), "Brightness 100%", wait=2)

        # Brightness 10%
        rc = next_rcode()
        params = struct.pack("!BBBBHH", rc, 0x20, 0x01, 0x01, 10, 0x0001)
        await send_and_wait(build_vendor_cmd(params), "Brightness 10%", wait=2)

        # Brightness 50%
        rc = next_rcode()
        params = struct.pack("!BBBBHH", rc, 0x20, 0x01, 0x01, 50, 0x0001)
        await send_and_wait(build_vendor_cmd(params), "Brightness 50%", wait=2)

        # CCT
        rc = next_rcode()
        params = struct.pack("!BBBBHH", rc, 0x20, 0x01, 0x03, 2700, 0x0001)
        await send_and_wait(build_vendor_cmd(params), "CCT 2700K", wait=2)

        rc = next_rcode()
        params = struct.pack("!BBBBHH", rc, 0x20, 0x01, 0x03, 6500, 0x0001)
        await send_and_wait(build_vendor_cmd(params), "CCT 6500K", wait=2)

        print("\nDone!")


def build_vendor_cmd(params):
    seq = next_seq()
    access = VENDOR_OPCODE + params
    upper = encrypt_upper(APPKEY, 0x01, seq, SRC_ADDR, DST_ADDR, access)
    first = (1 << 6) | (AID & 0x3F)
    lower = bytes([first]) + upper
    net = encrypt_network(0, 5, seq, SRC_ADDR, DST_ADDR, lower)
    return proxy_pdu(net)


if __name__ == "__main__":
    asyncio.run(main())
