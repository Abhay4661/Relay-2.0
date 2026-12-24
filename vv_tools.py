"""Automotive V&V utilities for Relay 2.0 (pure Python stdlib, zero pip installs).

Includes:
  - UDS (ISO 14229) hex frame decoder (SIDs, sub-functions, common DIDs, NRC codes)
  - CAN signal physical value decoder (Intel/little-endian & Motorola/big-endian)
  - CAN/CSV/ASC text log quick summary analyzer
"""

from __future__ import annotations

import csv
import io
import re
from collections import Counter
from pathlib import Path
from typing import Any


UDS_SERVICES: dict[int, str] = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x14: "ClearDiagnosticInformation",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress",
    0x24: "ReadScalingDataByIdentifier",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x2A: "ReadDataByPeriodicIdentifier",
    0x2C: "DynamicallyDefineDataIdentifier",
    0x2E: "WriteDataByIdentifier",
    0x2F: "InputOutputControlByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x35: "RequestUpload",
    0x36: "TransferData",
    0x37: "RequestTransferExit",
    0x38: "RequestFileTransfer",
    0x3D: "WriteMemoryByAddress",
    0x3E: "TesterPresent",
    0x83: "AccessTimingParameter",
    0x84: "SecuredDataTransmission",
    0x85: "ControlDTCSetting",
    0x86: "ResponseOnEvent",
    0x87: "LinkControl",
}

UDS_NRC: dict[int, str] = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x14: "responseTooLong",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x25: "noResponseFromSubnetComponent",
    0x26: "failurePreventsExecutionOfRequestedAction",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceedNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted",
    0x71: "transferDataSuspended",
    0x72: "generalProgrammingFailure",
    0x73: "wrongBlockSequenceCounter",
    0x78: "requestCorrectlyReceived-ResponsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
    0x81: "rpmTooHigh",
    0x82: "rpmTooLow",
    0x83: "engineIsRunning",
    0x84: "engineIsNotRunning",
    0x86: "temperatureTooHigh",
    0x87: "temperatureTooLow",
    0x88: "vehicleSpeedTooHigh",
    0x89: "vehicleSpeedTooLow",
    0x92: "voltageTooHigh",
    0x93: "voltageTooLow",
}

UDS_SUBFUNCTIONS: dict[tuple[int, int], str] = {
    (0x10, 0x01): "defaultSession",
    (0x10, 0x02): "programmingSession",
    (0x10, 0x03): "extendedDiagnosticSession",
    (0x10, 0x04): "safetySystemDiagnosticSession",
    (0x11, 0x01): "hardReset",
    (0x11, 0x02): "keyOffOnReset",
    (0x11, 0x03): "softReset",
    (0x19, 0x01): "reportNumberOfDTCByStatusMask",
    (0x19, 0x02): "reportDTCByStatusMask",
    (0x19, 0x04): "reportDTCSnapshotRecordByDTCNumber",
    (0x19, 0x06): "reportDTCExtDataRecordByDTCNumber",
    (0x19, 0x0A): "reportSupportedDTC",
    (0x31, 0x01): "startRoutine",
    (0x31, 0x02): "stopRoutine",
    (0x31, 0x03): "requestRoutineResults",
    (0x3E, 0x00): "zeroSubFunction",
    (0x85, 0x01): "on",
    (0x85, 0x02): "off",
}

COMMON_DIDS: dict[int, str] = {
    0xF180: "bootSoftwareIdentificationDataIdentifier",
    0xF181: "applicationSoftwareIdentificationDataIdentifier",
    0xF186: "activeDiagnosticSessionDataIdentifier",
    0xF187: "vehicleManufacturerSparePartNumber",
    0xF188: "vehicleManufacturerECUSoftwareNumber",
    0xF189: "vehicleManufacturerECUSoftwareVersionNumber",
    0xF18A: "systemSupplierIdentifier",
    0xF18B: "ECUManufacturingDate",
    0xF18C: "ECUSerialNumber",
    0xF190: "VINDataIdentifier",
    0xF191: "vehicleManufacturerECUHardwareNumber",
    0xF193: "systemSupplierECUHardwareVersionNumber",
    0xF195: "systemSupplierECUSoftwareVersionNumber",
    0xF197: "systemNameOrEngineType",
    0xF199: "programmingDate",
    0xF19D: "ECUInstallationDate",
}


def _parse_hex_bytes(raw: str) -> list[int]:
    cleaned = raw.replace("0x", "").replace("0X", "")
    # Reject invalid non-hex characters (allow whitespace, commas, hyphens, colons)
    if re.search(r"[^0-9a-fA-F\s,:\-]", cleaned):
        raise ValueError(f"Invalid hex input: {raw}")
    cleaned = re.sub(r"[\s,:\-]+", " ", cleaned).strip()
    tokens = cleaned.split()
    if len(tokens) == 1 and len(tokens[0]) >= 2 and len(tokens[0]) % 2 == 0:
        tokens = [tokens[0][i : i + 2] for i in range(0, len(tokens[0]), 2)]
    out: list[int] = []
    for tok in tokens:
        val = int(tok, 16)
        if not (0 <= val <= 0xFF):
            raise ValueError(f"Byte out of range: {tok}")
        out.append(val)
    if not out:
        raise ValueError("No valid hex bytes found.")
    return out


def decode_uds(raw_hex: str) -> dict[str, Any]:
    try:
        data = _parse_hex_bytes(raw_hex)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    sid = data[0]
    hex_str = " ".join(f"{b:02X}" for b in data)

    # Negative response: 7F <reqSID> <NRC>
    if sid == 0x7F and len(data) >= 3:
        req_sid = data[1]
        nrc = data[2]
        return {
            "ok": True,
            "raw": hex_str,
            "type": "negative_response",
            "service_id": f"0x{req_sid:02X}",
            "service_name": UDS_SERVICES.get(req_sid, "UnknownService"),
            "nrc": f"0x{nrc:02X}",
            "nrc_name": UDS_NRC.get(nrc, "Unknown/ManufacturerSpecificNRC"),
            "summary": f"Negative Response to {UDS_SERVICES.get(req_sid, f'0x{req_sid:02X}')}: NRC 0x{nrc:02X} ({UDS_NRC.get(nrc, 'Unknown')})",
        }

    is_pos = sid >= 0x40 and (sid - 0x40) in UDS_SERVICES
    base_sid = sid - 0x40 if is_pos else sid
    sname = UDS_SERVICES.get(base_sid, "Unknown/OEM Service")
    out: dict[str, Any] = {
        "ok": True,
        "raw": hex_str,
        "type": "positive_response" if is_pos else "request",
        "service_id": f"0x{base_sid:02X}",
        "service_name": sname,
        "payload_bytes": [f"{b:02X}" for b in data[1:]],
    }

    if base_sid in {0x10, 0x11, 0x19, 0x31, 0x3E, 0x85} and len(data) >= 2:
        sub_raw = data[1]
        suppress = bool(sub_raw & 0x80) and not is_pos
        sub_val = sub_raw & 0x7F if not is_pos else sub_raw
        sub_name = UDS_SUBFUNCTIONS.get((base_sid, sub_val), "Custom/Unknown")
        out["sub_function"] = f"0x{sub_val:02X} ({sub_name})" + (" [suppressPosRsp]" if suppress else "")

    if base_sid in {0x22, 0x2E, 0x2F} and len(data) >= 3:
        did = (data[1] << 8) | data[2]
        out["did"] = f"0x{did:04X} ({COMMON_DIDS.get(did, 'OEM/Custom DID')})"
        payload = data[3:]
        if payload:
            out["data_hex"] = " ".join(f"{b:02X}" for b in payload)
            ascii_txt = "".join(chr(b) if 32 <= b <= 126 else "." for b in payload)
            if any(32 <= b <= 126 for b in payload):
                out["data_ascii"] = ascii_txt

    if base_sid == 0x31 and len(data) >= 4:
        rid = (data[2] << 8) | data[3]
        out["routine_id"] = f"0x{rid:04X}"

    direction = "Positive Response" if is_pos else "Request"
    summary = f"{direction}: 0x{sid:02X} → {sname}"
    if out.get("did"):
        summary += f" | DID {out['did']}"
    elif out.get("sub_function"):
        summary += f" | SubFn {out['sub_function']}"
    out["summary"] = summary
    return out


def decode_can_signal(
    raw_hex: str,
    start_bit: int,
    length: int,
    byte_order: str = "intel",
    factor: float = 1.0,
    offset: float = 0.0,
    signed: bool = False,
) -> dict[str, Any]:
    """Extract raw integer & scaled physical value from a CAN frame payload."""
    try:
        data = _parse_hex_bytes(raw_hex)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if length < 1 or length > 64:
        raise ValueError("Signal length must be between 1 and 64 bits.")
    total_bits = len(data) * 8
    raw_val = 0

    if byte_order.lower().startswith("m"):  # Motorola (big-endian, DBC sawtooth numbering)
        bit_pos = start_bit
        for _ in range(length):
            byte_idx = bit_pos // 8
            bit_in_byte = bit_pos % 8
            if byte_idx >= len(data):
                raise ValueError("Signal extends beyond provided payload bytes.")
            bit_val = (data[byte_idx] >> bit_in_byte) & 1
            raw_val = (raw_val << 1) | bit_val
            if bit_in_byte == 0:
                bit_pos = (byte_idx + 1) * 8 + 7
            else:
                bit_pos -= 1
    else:  # Intel (little-endian)
        if start_bit < 0 or (start_bit + length) > total_bits:
            raise ValueError(f"Signal bits [{start_bit}..{start_bit + length - 1}] exceed frame length ({total_bits} bits).")
        packed = int.from_bytes(bytes(data), "little")
        raw_val = (packed >> start_bit) & ((1 << length) - 1)

    if signed and (raw_val & (1 << (length - 1))):
        raw_val -= 1 << length

    physical = raw_val * float(factor) + float(offset)
    return {
        "ok": True,
        "frame_hex": " ".join(f"{b:02X}" for b in data),
        "raw_dec": raw_val,
        "raw_hex": f"0x{raw_val & ((1 << length) - 1):X}",
        "physical": round(physical, 6),
        "byte_order": "motorola" if byte_order.lower().startswith("m") else "intel",
        "start_bit": start_bit,
        "length": length,
        "factor": factor,
        "offset": offset,
        "signed": signed,
    }


def analyze_log_file(path: Path) -> dict[str, Any]:
    """Quick summary of a CAN/ASC/TRC/CSV log file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    ext = path.suffix.lower()

    if ext == ".csv":
        reader = csv.reader(io.StringIO(text))
        rows = list(reader)
        header = rows[0] if rows else []
        data_rows = rows[1:] if len(rows) > 1 else []
        return {
            "ok": True,
            "file": path.name,
            "format": "csv",
            "total_lines": len(lines),
            "columns": header,
            "row_count": len(data_rows),
            "sample_rows": data_rows[:5],
        }

    # Generic ASC/TRC/CAN text log ID frequency scanner
    id_counter: Counter[str] = Counter()
    error_lines = 0
    asc_re = re.compile(r"\b(?:0x)?([0-9A-Fa-f]{2,8})\s+(?:Rx|Tx|d|\d)")
    for ln in lines:
        low = ln.lower()
        if "error" in low or "errorframe" in low or "bus off" in low or "timeout" in low:
            error_lines += 1
        m = asc_re.search(ln)
        if m:
            id_counter[f"0x{m.group(1).upper()}"] += 1

    return {
        "ok": True,
        "file": path.name,
        "format": ext.lstrip(".") or "text",
        "total_lines": len(lines),
        "unique_ids": len(id_counter),
        "top_ids": [{"id": k, "count": v} for k, v in id_counter.most_common(12)],
        "error_like_lines": error_lines,
        "preview": "\n".join(lines[:10])[:1500],
    }
