# nanparty

MIDI-controlled Nanlite PavoTube II 6C RGB tube lights over BLE mesh.

Creates a virtual MIDI port that any DAW (Bitwig, Ableton, etc.) can send to,
mapping CCs and notes to light parameters in real time.

## How It Works

The PavoTube II 6C uses BLE mesh with a vendor-specific protocol
(company ID `0x1111`). This project provisions the light with our own mesh
keys, then bridges MIDI control changes to light commands.

See [PROTOCOL.md](PROTOCOL.md) for the full protocol reference.

## Setup

### 1. Install

```bash
uv sync
```

### 2. Provision the Light

Factory-reset the PavoTube (hold the power button), then:

```bash
uv run python provision.py
```

This runs the BT Mesh provisioning protocol, installs our NetKey/AppKey,
and saves the derived keys to `mesh_keys.json`.

### 3. Run the MIDI Bridge

```bash
uv run python midi_bridge.py
```

This connects to the light, opens a virtual MIDI port called
**"PavoTube II 6C"**, and starts listening.

### MIDI Mapping

| MIDI | Parameter | Range |
|------|-----------|-------|
| CC 1 (Mod Wheel) | Hue | 0–360° |
| CC 2 | Saturation | 0–100% |
| CC 7 (Volume) | Brightness | 0–100% |
| CC 3 | CCT (Kelvin) | 2700–7500 K |
| CC 4 | GM tint | — |
| CC 5 | Mode select | 0–42 = CCT, 43–85 = HSI, 86–127 = Effects |
| Note On | Hue flash | note × 3°, velocity → brightness |

## Files

| File | Purpose |
|------|---------|
| `midi_bridge.py` | MIDI → BLE light bridge (main entry point) |
| `controller2.py` | BLE mesh crypto, PDU building, network stack |
| `provision.py` | BT Mesh provisioning (first-time setup) |
| `PROTOCOL.md` | Clean protocol reference |

## References

- [kitprojects/nanlite-reverse-engineering](https://github.com/kitprojects/nanlite-reverse-engineering) — FS-300B BLE mesh RE (where the vendor opcode and PDU format originated)
