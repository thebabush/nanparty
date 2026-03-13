"""
MIDI → Nanlite PavoTube II 6C Bridge

Creates a virtual MIDI port that Bitwig can send to.
Maps MIDI CCs to light parameters over BLE mesh.

MIDI CC Mapping:
  CC1  (Mod Wheel) → Hue        (0-360)
  CC2              → Saturation  (0-100)
  CC7  (Volume)    → Brightness  (0-1000)
  CC3              → CCT Kelvin  (2700-7500)
  CC4              → GM tint
  CC5              → Mode: 0-42=CCT, 43-85=HSI, 86-127=Effects

Note On → flash color based on note number (hue = note * 3)
"""

import asyncio
import struct
import signal
import sys
from controller2 import (
    KEYS, NID, AID, ENCRYPTION_KEY, PRIVACY_KEY, APPKEY, DEVICE_KEY,
    IV_INDEX, SRC_ADDR, DST_ADDR, MESH_IN, MESH_OUT, AUTH_NOTIFY, AUTH_WRITE,
    VENDOR_OPCODE, next_seq, next_rcode,
    encrypt_upper, encrypt_network, proxy_pdu
)
from bleak import BleakScanner, BleakClient

try:
    import mido
except ImportError:
    print("Installing mido...")
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "mido", "python-rtmidi"])
    import mido


# ============================================================
# Light control
# ============================================================
class PavoTubeController:
    def __init__(self, client):
        self.client = client
        self.current_mode = None

    def _build(self, tc, oc, val):
        rc = next_rcode()
        params = struct.pack('!BBBBHH', rc, 0x20, tc, oc, val, 0x0001)
        seq = next_seq()
        access = VENDOR_OPCODE + params
        upper = encrypt_upper(APPKEY, 0x01, seq, SRC_ADDR, DST_ADDR, access)
        first = (1 << 6) | (AID & 0x3F)
        lower = bytes([first]) + upper
        net = encrypt_network(0, 5, seq, SRC_ADDR, DST_ADDR, lower)
        return proxy_pdu(net)

    def _build_mode(self, mode, sub_h=0, sub_l=0):
        rc = next_rcode()
        params = bytes([rc, 0x20, 0x09, mode, sub_h, sub_l, 0x00, 0x01])
        seq = next_seq()
        access = VENDOR_OPCODE + params
        upper = encrypt_upper(APPKEY, 0x01, seq, SRC_ADDR, DST_ADDR, access)
        first = (1 << 6) | (AID & 0x3F)
        lower = bytes([first]) + upper
        net = encrypt_network(0, 5, seq, SRC_ADDR, DST_ADDR, lower)
        return proxy_pdu(net)

    async def set_mode(self, mode):
        if self.current_mode != mode:
            await self.client.write_gatt_char(
                MESH_IN, self._build_mode(mode), response=False)
            self.current_mode = mode

    async def set_brightness(self, val_0_1000):
        await self.client.write_gatt_char(
            MESH_IN, self._build(0x01, 0x01, val_0_1000), response=False)

    async def set_hue(self, val_0_360):
        await self.set_mode(3)  # HSI
        await self.client.write_gatt_char(
            MESH_IN, self._build(0x01, 0x05, val_0_360), response=False)

    async def set_saturation(self, val_0_100):
        await self.set_mode(3)  # HSI
        await self.client.write_gatt_char(
            MESH_IN, self._build(0x01, 0x0C, val_0_100 << 8), response=False)

    async def set_cct(self, kelvin):
        await self.set_mode(2)  # CCT
        await self.client.write_gatt_char(
            MESH_IN, self._build(0x01, 0x03, kelvin), response=False)

    async def set_gm(self, val):
        await self.set_mode(2)  # CCT
        await self.client.write_gatt_char(
            MESH_IN, self._build(0x01, 0x04, val), response=False)


# ============================================================
# MIDI → Light mapping
# ============================================================
def midi_to_hue(val):
    return int(val * 360 / 127)

def midi_to_sat(val):
    return int(val * 100 / 127)

def midi_to_brightness(val):
    return int(val * 1000 / 127)

def midi_to_cct(val):
    return int(2700 + val * (7500 - 2700) / 127)


async def main():
    print("=" * 50)
    print("  PavoTube II 6C — MIDI Bridge")
    print("=" * 50)

    # Find and connect
    print("\nScanning for NanGuang...")
    dev = await BleakScanner.find_device_by_name("NanGuang", timeout=15)
    if not dev:
        print("Not found!")
        return

    print(f"Connecting to {dev.address}...")
    async with BleakClient(dev.address) as client:
        # Auth
        await client.start_notify(AUTH_NOTIFY, lambda s, d: None)
        await client.write_gatt_char(AUTH_WRITE, b"$FSCCMD001$\r\n", response=False)
        await asyncio.sleep(1)
        await client.start_notify(MESH_OUT, lambda s, d: None)
        await asyncio.sleep(0.5)

        ctrl = PavoTubeController(client)

        # Init: HSI mode, low brightness
        await ctrl.set_mode(3)
        await asyncio.sleep(0.3)
        await ctrl.set_brightness(10)
        await asyncio.sleep(0.3)

        # Open virtual MIDI port
        port_name = "PavoTube II 6C"
        midi_in = mido.open_input(port_name, virtual=True)
        print(f"\n✓ Connected to light")
        print(f"✓ MIDI port '{port_name}' created")
        print(f"\nCC Mapping:")
        print(f"  CC1  → Hue (0-360)")
        print(f"  CC2  → Saturation (0-100)")
        print(f"  CC7  → Brightness (0-1000)")
        print(f"  CC3  → CCT Kelvin (2700-7500)")
        print(f"  CC4  → GM tint")
        print(f"  CC5  → Mode (0-42=CCT, 43-85=HSI, 86+=Effects)")
        print(f"\nNote On → Hue flash (note * 3°)")
        print(f"\nWaiting for MIDI... (Ctrl+C to quit)")

        # Throttle: min interval between same-parameter updates
        MIN_INTERVAL = 0.04  # 25 Hz max update rate
        last_send = {}

        try:
            while True:
                # Poll MIDI (non-blocking)
                msg = midi_in.poll()
                if msg is None:
                    await asyncio.sleep(0.005)
                    continue

                now = asyncio.get_event_loop().time()

                if msg.type == 'control_change':
                    cc, val = msg.control, msg.value

                    # Throttle
                    key = f"cc{cc}"
                    if key in last_send and (now - last_send[key]) < MIN_INTERVAL:
                        continue
                    last_send[key] = now

                    if cc == 1:
                        hue = midi_to_hue(val)
                        await ctrl.set_hue(hue)
                        print(f"  Hue → {hue}°", end="\r")
                    elif cc == 2:
                        sat = midi_to_sat(val)
                        await ctrl.set_saturation(sat)
                        print(f"  Sat → {sat}%", end="\r")
                    elif cc == 7:
                        brt = midi_to_brightness(val)
                        await ctrl.set_brightness(brt)
                        print(f"  Brightness → {brt/10:.0f}%", end="\r")
                    elif cc == 3:
                        cct = midi_to_cct(val)
                        await ctrl.set_cct(cct)
                        print(f"  CCT → {cct}K", end="\r")
                    elif cc == 4:
                        await ctrl.set_gm(val)
                        print(f"  GM → {val}", end="\r")
                    elif cc == 5:
                        if val < 43:
                            await ctrl.set_mode(2)
                            print(f"  Mode → CCT", end="\r")
                        elif val < 86:
                            await ctrl.set_mode(3)
                            print(f"  Mode → HSI", end="\r")
                        else:
                            await ctrl.set_mode(7)
                            print(f"  Mode → Effects", end="\r")

                elif msg.type == 'note_on' and msg.velocity > 0:
                    hue = int(msg.note * 360 / 127)
                    brt = int((msg.velocity - 1) * 1000 / 126)
                    await ctrl.set_hue(hue)
                    await ctrl.set_brightness(brt)
                    print(f"  Note {msg.note} vel={msg.velocity} → Hue {hue}° Brt {brt/10:.0f}%", end="\r")

                elif msg.type == 'note_off' or (msg.type == 'note_on' and msg.velocity == 0):
                    pass  # ignore note off — brightness/sat via CC only

        except KeyboardInterrupt:
            print("\n\nShutting down...")
            midi_in.close()


if __name__ == "__main__":
    asyncio.run(main())
