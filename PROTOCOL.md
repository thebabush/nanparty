# Nanlite PavoTube II 6C — BLE Mesh Protocol

Protocol reference for controlling the PavoTube II 6C over BLE mesh.
Reverse-engineered from firmware `PavoTubeII6C_V1.00.11`.

---

## Connection

The PavoTube uses a **Feasycom** BLE module exposing standard BT Mesh Proxy
(UUID `0x1828`) and a vendor auth service (UUID `0xFFF0`).

### GATT Characteristics

| UUID | Direction | Purpose |
|------|-----------|---------|
| `0x2ADD` | Write | Mesh Proxy Data In |
| `0x2ADE` | Notify | Mesh Proxy Data Out |
| `0xFFF2` | Write | Feasycom auth / vendor commands |
| `0xFFF1` | Notify | Feasycom auth responses |

### Connection Sequence

1. Connect to the device advertising as `NanGuang`
2. Subscribe to `0xFFF1` notifications
3. Write `$FSCCMD001$\r\n` to `0xFFF2` (Feasycom auth handshake)
4. Wait for auth acknowledgement (~1 s)
5. Subscribe to `0x2ADE` (Mesh Proxy Data Out)
6. Send mesh proxy PDUs to `0x2ADD`

### Provisioning

An unprovisioned device advertises service UUID `0x1827` (Mesh Provisioning).
After provisioning, it switches to `0x1828` (Mesh Proxy).

Provisioning follows the standard BT Mesh provisioning protocol (FIPS P-256
ECDH, no OOB). See `provision.py` for a working implementation. After
provisioning you must:

1. **Config AppKey Add** — install an AppKey (opcode `0x00`, DevKey-encrypted)
2. **Config Model App Bind** — bind the AppKey to vendor model
   `CID=0x1111 MID=0x1111` (opcode `0x803D`, DevKey-encrypted)

---

## Vendor Model

| Field | Value |
|-------|-------|
| Company ID | `0x1111` |
| Model ID | `0x1111` |
| Opcode (3-byte) | `0xC1 0x11 0x11` |

All light-control commands use this vendor opcode followed by an **8-byte
access PDU** (the "params"). The opcode + params form the BT Mesh access layer
payload, encrypted with the AppKey.

---

## Access PDU (8 bytes)

```
Byte  0:  rCode      — rolling counter 0–7, increment per command
Byte  1:  funcCode   — operation bitfield
Byte  2:  typeCode   — command category
Byte  3:  optionCode — specific parameter / sub-command
Byte  4:  value_H    — parameter value, big-endian uint16
Byte  5:  value_L
Byte  6:  channel_H  — session/channel echo, big-endian uint16
Byte  7:  channel_L
```

### funcCode Bitfield

| Bit(s) | Name | Meaning |
|--------|------|---------|
| 7 | multiFrame | Fragmented / long command |
| 6 | withModeCode | — |
| 5 | op | `0` = QUERY, `1` = SET |
| 4–3 | lightType | Special routing when `== 2` |
| 2 | hasAddr | Extended address format |
| 1 | reserved | — |
| 0 | needReturn | `1` = expect response from device |

Common values: **`0x20`** = SET, **`0x01`** = QUERY, **`0x02`** = response from light.

### typeCode (Command Categories)

| typeCode | Description |
|----------|-------------|
| `0x01` | **Light parameter control** (brightness, CCT, hue, effect params) |
| `0x03` | **State query / report** (full device state) |
| `0x09` | **Set mode** (switch light mode + optional sub-mode) |
| `0x0A` | **Set sub-mode** (change effect/preset within current mode) |
| `0x05` | Dead stub (echo-only, no action) |
| `0x06` | Dead stub |
| `0x07` | Dead stub |
| `0x08` | Dead stub |

---

## Light Modes

The active mode determines which parameters are available.

| Mode ID | Name | Sub-mode variable | BLE-switchable? |
|---------|------|--------------------|-----------------|
| `2` | CCT (colour temperature) | CCT index | ✓ |
| `3` | HSI (hue/saturation) | — | ✓ |
| `6` | RGBWW (direct channel) | — | ✗ (button only) |
| `7` | Effects set A | Effect ID (4–18) | ✓ |
| `8` | Effects set B | Effect ID (27–36) | ✗ (button only) |
| `9` | Effects set C | Effect ID (19–26) | ✗ (button only) |

**Modes 6, 8, 9 are only reachable via the physical button.** The BLE
set-mode handler rejects them with error code 4.

---

## Mode Switching (typeCode `0x09`)

The light mode is **never changed implicitly** by parameter writes — you must
explicitly switch modes first.

### SET MODE Packet

```
Byte 0:  rCode
Byte 1:  0x20        (funcCode = SET)
Byte 2:  0x09        (typeCode = SET_MODE)
Byte 3:  new_mode    (2=CCT, 3=HSI, 7=Effects A)
Byte 4:  0x0A        (sub-mode-follows flag; omit for mode-only switch)
Byte 5:  sub_mode_id (see table below)
Byte 6:  session_H
Byte 7:  session_L
```

If byte 4 is not `0x0A`, the sub-mode byte is ignored.

### Sub-mode IDs

| Mode | Sub-mode ID | Meaning |
|------|-------------|---------|
| 2 (CCT) | `0x02` | Max lux output |
| 2 (CCT) | `0x03` | Constant lux output |
| 7 (FX A) | `0x04`–`0x12` | Effect preset ID (see Effects table) |

### Response

On success: funcCode=`0x02`, optionCode=`0x01`.
On error: funcCode=`0x02`, optionCode=`0x04`.

---

## Sub-Mode Switch (typeCode `0x0A`)

Changes the effect/preset **within** the current mode, without switching modes.

```
Byte 3:  new_sub_mode_id
```

Valid IDs per mode:
- **CCT (2):** `2` or `3`
- **Effects A (7):** `4`–`18`
- **Effects B (8):** `27`, `28`, `29`, `32`, `36`
- **Effects C (9):** `19`–`26`

---

## Light Control (typeCode `0x01`)

Main parameter read/write. The **optionCode** (byte 3) selects the parameter.
The **value** field (bytes 4–5, big-endian) carries the data.

Direction is determined by funcCode bit 5: `1` = SET (write), `0` = QUERY (read).

### optionCode Map

| optionCode | Parameter | Range |
|-----------|-----------|-------|
| `0x01` | Brightness | 0–1000 |
| `0x02` | Speed / transition interval | — |
| `0x03` | Mode-dependent param 1 | See per-mode tables |
| `0x04` | Mode-dependent param 2 | See per-mode tables |
| `0x05` | Mode-dependent param 3 | See per-mode tables |
| `0x06` | Mode-dependent param 4 | — |
| `0x07` | Mode-dependent param 5 | — |
| `0x08` | Mode-dependent param 6 | (modes 7/8 only) |
| `0x09` | Mode-dependent param 7 | (modes 7/8 only) |
| `0x0A` | Mode-dependent param 8 | (mode 7 only) |
| `0x0B` | Mode-dependent param 9 | (mode 7 only) |
| `0x0C` | Byte param (upper byte only) | — |

Params `0x03`–`0x0C` depend on the active mode and effect.

### CCT Mode (mode 2)

| optionCode | Parameter | Range |
|-----------|-----------|-------|
| `0x01` | Brightness | 0–1000 |
| `0x02` | Speed | — |
| `0x03` | Colour temperature (Kelvin) | 2700–7500 |
| `0x04` | Green/magenta tint offset | — |

### HSI Mode (mode 3)

| optionCode | Parameter | Range |
|-----------|-----------|-------|
| `0x01` | Brightness | 0–1000 |
| `0x05` | Hue | 0–360 |
| `0x0C` | Saturation (byte, in upper byte) | 0–100 |

### RGBWW Mode (mode 6)

Only `0x03` is writable (CCT-style value, default 3200 K). The RGB/WW hardware
channels are not individually controllable over BLE. No state query response
is provided for this mode.

---

## State Query (typeCode `0x03`)

Send with funcCode=`0x01` (QUERY), optionCode=`0x01` to request the full
device state. The response is a multi-byte payload whose layout depends on
the current mode.

### Response Common Prefix (bytes 0–12)

```
[rCode][funcCode_resp][session_H][session_L]
[0x01][0x01][0x04][0x03][0x01]
[addr_lo][addr_hi][addr_ext][0x00]
```

### CCT Response (mode 2) — 24 bytes total

| Offset | Field |
|--------|-------|
| 13 | `0x0A` (param count) |
| 14–15 | Brightness (BE uint16) |
| 16 | Mode (`0x02`) |
| 17 | CCT index |
| 18 | CCT param 3 |
| 19–20 | Kelvin (BE uint16) |
| 21–22 | GM tint (BE uint16) |
| 23 | CCT param 4 |

### HSI Response (mode 3) — 21 bytes total

| Offset | Field |
|--------|-------|
| 13 | `0x07` (param count) |
| 14–15 | Brightness (BE uint16) |
| 16 | Mode (`0x03`) |
| 17 | `0x01` |
| 18–19 | Hue (BE uint16) |
| 20 | Saturation |

### Effects Response (mode 7) — variable length

| Offset | Field |
|--------|-------|
| 13 | Param count |
| 14–15 | Brightness (BE uint16) |
| 16 | Mode (`0x07`) |
| 17 | Effect ID |
| 18+ | Effect-specific parameters |

**Modes 6, 8, 9 return 0 bytes** for state queries.

---

## Effects (Mode 7 — Set A)

Each effect has its own parameter layout. Parameters are read/written via
typeCode `0x01` with the appropriate optionCode, or bulk-read via state query.

| Effect ID | Name | State Query Payload Length |
|-----------|------|---------------------------|
| 4 | Hue Cycle | 17 |
| 5 | CCT Cycle | 18 |
| 6 | Multi Color | 22 |
| 7 | Flash 1 | 16 |
| 8 | Flash 2 | 13 |
| 9 | Pulse | 12 |
| 10 | Solid | 7 |
| 11 | Multi Flash | 19 |
| 12 | CCT Flash | 9 |
| 13 | Police | 20 |
| 14 | Candle | 27 |
| 15 | Breathe | 14 |
| 16 | Rainbow | 34 |
| 17 | Fire | 15 |
| 18 | Sparkle | 16 |

### Common Effect Parameters

Many effects share a similar structure:

- **Color mode byte**: `1` = CCT-based, `240`/`241` = HSI-based
- **CCT** (uint16): colour temperature in Kelvin
- **Hue** (uint16): 0–360
- **Saturation** (uint16): 0–100
- **Brightness** (byte): 0–100 %
- **Speed** (byte): step rate
- **Direction** (byte): animation direction
- **Loop count** (byte): number of repetitions
- **Duration** (uint16): milliseconds

### Effects Set B (mode 8)

| Effect ID | Notes |
|-----------|-------|
| 27, 28, 29, 32, 36 | Parameters via typeCode `0x01`, optionCodes `0x03`–`0x1B` |

### Effects Set C (mode 9)

| Effect ID | Notes |
|-----------|-------|
| 19–26 | Parameters via typeCode `0x01`, optionCodes `0x03`+ |

Sets B and C have **no state query support** and **no full-state restore**.

---

## Long-Packet Full-State Restore

Triggered when funcCode bits 3–4 equal `2`. Used to bulk-restore device
state. **Only valid for modes 2, 3, and 7.**

### Payload Layout

```
Byte  0:  rCode
Byte  1:  direction (0x01=request, 0x02=response)
Byte  2–3: session (BE uint16)
...
Byte  7:  param_count
Byte  8–9: brightness (BE uint16)
Byte 10:  mode (2, 3, or 7)
Byte 11:  sub_mode_id
```

Mode-specific continuation follows byte 11 (CCT params, HSI params, or
per-effect param block matching the state query layout).

---

## Replay Protection

BT Mesh has replay protection: the device rejects any message with a sequence
number ≤ the last seen seq from a given source address. The tools in this
repo persist the sequence counter to `.mesh_seq`.

If the device stops responding, it likely means your sequence number fell
behind. Delete `.mesh_seq` and restart with a higher value, or re-provision
the device.

---

## Quick Reference — Common Commands

All examples use `channel = 0x0001`.

### Set Brightness to 50%

```
rCode  0x20  0x01  0x01  0x01F4  0x0001
                               ^^^^^ 500 = 50% of 0-1000
```

### Set CCT to 4000K (requires mode 2)

```
rCode  0x20  0x01  0x03  0x0FA0  0x0001
```

### Set Hue to 180° (requires mode 3)

```
rCode  0x20  0x01  0x05  0x00B4  0x0001
```

### Switch to HSI Mode

```
rCode  0x20  0x09  0x03  0x00  0x00  session_H  session_L
```

### Switch to Effects Mode A, Effect 13 (Police)

```
rCode  0x20  0x09  0x07  0x0A  0x0D  session_H  session_L
```

### Query Full State

```
rCode  0x01  0x03  0x01  0x0000  0x0000
```
