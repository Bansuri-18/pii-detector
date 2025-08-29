import re, json, sys, os
import pandas as pd

INPUT_PATH = sys.argv[1] if len(sys.argv) > 1 else "iscp_pii_dataset.csv"
OUTPUT_PATH = "redacted_output_Vansika_Jhawar.csv"

RE_PHONE = re.compile(r"\d")
RE_EMAIL = re.compile(r"(^[^@\s]+)@([^@\s]+\.[^@\s]+$)")
RE_AADHAR = re.compile(r"\b\d{12}\b")
RE_PASSPORT = re.compile(r"\b[A-PR-WYa-pr-wy][0-9]{7}\b")  
RE_UPI = re.compile(r"^[\w\.\-\+]{1,64}@[a-zA-Z]{2,64}$")  
RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def digit(s):
    return ''.join(re.findall(r'\d', s or ''))

def mask_phone(val):
    if val is None: return val
    digits = digit(val)
    if len(digits) >= 10:
        masked = digits[:2] + "X"*(len(digits)-4) + digits[-2:]
        return masked
    return val

def mask_aadhar(val):
    if val is None: return val
    digits = digit(val)
    if len(digits) == 12:
        return digits[:4] + "X"*4 + digits[-4:]
    return val

def mask_email(val):
    if val is None: return val
    m = RE_EMAIL.match(val.strip())
    if not m:
        return val
    local, domain = m.group(1), m.group(2)
    if len(local) <= 2:
        local_masked = local[0] + "X"*(len(local)-1) if len(local) >= 1 else "X"
    else:
        local_masked = local[:2] + "X"*(len(local)-2)
    return local_masked + "@" + domain

def mask_name(val):
    if val is None: return val
    parts = str(val).split()
    masked_parts = []
    for p in parts:
        if len(p) <= 1:
            masked_parts.append(p)
        else:
            masked_parts.append(p[0] + "X"*(len(p)-1))
    return " ".join(masked_parts)

def mask_passport(val):
    if val is None: return val
    s = str(val).strip()
    if len(s) >= 3:
        return s[0] + "X"*(len(s)-3) + s[-2:]
    return "X"*len(s)

def mask_upi(val):
    if val is None: return val
    s = str(val).strip()
    if "@" in s:
        local, sep, domain = s.partition("@")
        if len(local) <=2:
            local_masked = local[0] + "X"*(len(local)-1) if local else "X"
        else:
            local_masked = local[:2] + "X"*(len(local)-2)
        return local_masked + "@" + domain
    return "X"*len(s)

def mask_ip(val):
    if val is None: return val
    m = RE_IP.search(str(val))
    if not m:
        return val
    ip = m.group(0)
    parts = ip.split(".")
    if len(parts) == 4:
        return parts[0] + ".X.X." + parts[-1]
    return "X"*len(ip)

def device(val):
    if val is None: return val
    s = str(val)
    if len(s) <= 6:
        return "X"*len(s)
    return s[:3] + "X"*(len(s)-6) + s[-3:]

def standalone_pii(record):
    """Return dict of found standalone PII fields and masked values"""
    found = {}
    for key in ("phone", "contact", "customer_id"):
        v = record.get(key)
        if v:
            digits = digit(str(v))
            if len(digits) >= 10:
                found["phone"] = mask_phone(v)
                break
    v = record.get("aadhar")
    if v:
        digits = digit(str(v))
        if len(digits) == 12:
            found["aadhar"] = mask_aadhar(v)
    v = record.get("passport")
    if v and RE_PASSPORT.search(str(v)):
        found["passport"] = mask_passport(v)
    v = record.get("upi_id")
    if v and "@" in str(v):
        if RE_UPI.match(str(v)):
            found["upi_id"] = mask_upi(v)
    v = record.get("ip_address")
    if v and RE_IP.search(str(v)):
        found["ip_address"] = mask_ip(v)
    v = record.get("device_id")
    if v:
        found["device_id"] = device(v)

    return found

def combinatorial_pii(record):
    """Return set of combinatorial PII types present in record"""
    present = set()
    name = record.get("name") or ""
    first = record.get("first_name") or ""
    last = record.get("last_name") or ""
    if (name and len(str(name).split()) >= 2) or (first and last):
        present.add("name")
    email = record.get("email")
    if email and RE_EMAIL.match(str(email).strip()):
        present.add("email")
    address = record.get("address")
    city = record.get("city")
    pin = record.get("pin_code") or record.get("pin") or record.get("pincode")
    if address and city and pin:
        if any(ch.isdigit() for ch in str(pin)):
            present.add("physical_address")
    ip = record.get("ip_address")
    dev = record.get("device_id")
    if (ip and RE_IP.search(str(ip))) or dev:
        present.add("device_or_ip")

    return present

def process_row(record_json):

    standalone = standalone_pii(record_json)
    combinatorial = combinatorial_pii(record_json)
    is_pii = False
    if standalone:
        is_pii = True
    if len(combinatorial) >= 2:
        is_pii = True
    redacted = dict(record_json) 
    for k, masked in standalone.items():
        redacted[k] = masked
    if "name" in combinatorial and is_pii:
        if record_json.get("name"):
            redacted["name"] = mask_name(record_json.get("name"))
        if record_json.get("first_name") and record_json.get("last_name"):
            redacted["first_name"] = mask_name(record_json.get("first_name"))
            redacted["last_name"] = mask_name(record_json.get("last_name"))
    if "email" in combinatorial and is_pii:
        if record_json.get("email"):
            redacted["email"] = mask_email(record_json.get("email"))
    if "physical_address" in combinatorial and is_pii:
        if record_json.get("address"):
            redacted["address"] = "[REDACTED_ADDRESS]"
        if record_json.get("city"):
            redacted["city"] = "[REDACTED]"
        if record_json.get("pin_code"):
            redacted["pin_code"] = "[REDACTED]"
    if "device_or_ip" in combinatorial and is_pii:
        if record_json.get("ip_address"):
            redacted["ip_address"] = mask_ip(record_json.get("ip_address"))
        if record_json.get("device_id"):
            redacted["device_id"] = device(record_json.get("device_id"))
    if record_json.get("passport") and RE_PASSPORT.search(str(record_json.get("passport"))):
        redacted["passport"] = mask_passport(record_json.get("passport"))
    if record_json.get("upi_id") and RE_UPI.match(str(record_json.get("upi_id"))):
        redacted["upi_id"] = mask_upi(record_json.get("upi_id"))

    return redacted, is_pii

def main():
    if not os.path.exists(INPUT_PATH):
        print("Input file not found:", INPUT_PATH)
        sys.exit(2)

    df = pd.read_csv(INPUT_PATH)
    out_rows = []
    for idx, row in df.iterrows():
        record_id = row.get("record_id") if "record_id" in row else idx+1
        data_json_raw = row.get("Data_json") if "Data_json" in row else row.get("data_json") or "{}"
        parsed = {}
        if pd.isna(data_json_raw):
            parsed = {}
        else:
            if isinstance(data_json_raw, str):
                try:
                    parsed = json.loads(data_json_raw)
                except Exception:
                    try:
                        parsed = json.loads(data_json_raw.replace("'", '"'))
                    except Exception:
                        parsed = {}
            elif isinstance(data_json_raw, dict):
                parsed = data_json_raw
            else:
                parsed = {}

        redacted_dict, is_pii = process_row(parsed)
        redacted_json_str = json.dumps(redacted_dict, ensure_ascii=False)
        out_rows.append({
            "record_id": record_id,
            "redacted_data_json": redacted_json_str,
            "is_pii": bool(is_pii)
        })

    out_df = pd.DataFrame(out_rows, columns=["record_id", "redacted_data_json", "is_pii"])
    out_df.to_csv(OUTPUT_PATH, index=False)
    print("Wrote output to", OUTPUT_PATH)

if __name__ == "__main__":
    main()