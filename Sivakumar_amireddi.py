import sys
import csv
import json
import re

# ----------------------------
# Regex Definitions
# ----------------------------
PHONE_REGEX = re.compile(r'\b\d{10}\b')
AADHAR_REGEX = re.compile(r'\b\d{4}\s?\d{4}\s?\d{4}\b')
PASSPORT_REGEX = re.compile(r'\b[A-PR-WYa-pr-wy][1-9]\d{6}\b')
UPI_REGEX = re.compile(r'\b[\w\.\-]{2,256}@[a-zA-Z]{2,64}\b')
EMAIL_REGEX = re.compile(r'\b[\w\.-]+@[\w\.-]+\.\w+\b')
IP_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

# ----------------------------
# Masking Functions
# ----------------------------
def mask_phone(phone):
    return phone[:2] + 'X' * 6 + phone[-2:]

def mask_aadhar(aadhar):
    return "XXXX XXXX " + aadhar[-4:]

def mask_passport(passport):
    return passport[0] + "XXXXXX" + passport[-1]

def mask_upi(upi):
    return "XXXXXX@" + upi.split("@")[-1]

def mask_email(email):
    parts = email.split("@")
    masked_local = parts[0][:2] + "XXX"
    return masked_local + "@" + parts[1]

def mask_name(name):
    parts = name.split()
    return " ".join(p[0] + "XXX" for p in parts)

def mask_ip(ip):
    return ip.split(".")[0] + ".XXX.XXX.XXX"

# ----------------------------
# Detection Logic
# ----------------------------
def is_standalone_pii(value):
    return (
        PHONE_REGEX.search(value) or
        AADHAR_REGEX.search(value) or
        PASSPORT_REGEX.search(value) or
        UPI_REGEX.search(value)
    )

def redact_standalone_pii(key, value):
    if PHONE_REGEX.fullmatch(value):
        return mask_phone(value)
    elif AADHAR_REGEX.fullmatch(value):
        return mask_aadhar(value)
    elif PASSPORT_REGEX.fullmatch(value):
        return mask_passport(value)
    elif UPI_REGEX.fullmatch(value):
        return mask_upi(value)
    return value

def detect_combinatorial_pii(record):
    combinatorials = ['name', 'email', 'address', 'ip_address', 'device_id']
    count = 0
    for field in combinatorials:
        if field in record and record[field]:
            count += 1
    return count >= 2

def redact_combinatorial_pii(key, value):
    if key == 'name':
        return mask_name(value)
    elif key == 'email':
        return mask_email(value)
    elif key == 'address':
        return '[REDACTED_ADDRESS]'
    elif key == 'ip_address':
        return mask_ip(value)
    elif key == 'device_id':
        return '[REDACTED_DEVICE_ID]'
    return value

# ----------------------------
# Main Processing
# ----------------------------
def process_file(input_csv):
    output_file = "redacted_output_sivakumar_amireddi.csv"
    with open(input_csv, newline='', encoding='utf-8') as infile, \
         open(output_file, 'w', newline='', encoding='utf-8') as outfile:

        reader = csv.DictReader(infile, delimiter='\t')
        reader.fieldnames = [name.strip().replace('\ufeff', '').lower() for name in reader.fieldnames]

        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            # Normalize keys in each row
            row = {k.strip().replace('\ufeff', '').lower(): v for k, v in row.items()}

            record_id = row.get('record_id')
            if not record_id:
                print("Skipping row with missing record_id:", row)
                continue

            try:
                data_json = json.loads(row.get('data_json', '{}'))
            except json.JSONDecodeError:
                print(f"Skipping record_id {record_id}: Invalid JSON")
                continue

            redacted = {}
            standalone_pii_detected = False

            for key, value in data_json.items():
                if not isinstance(value, str):
                    redacted[key] = value
                    continue

                if is_standalone_pii(value):
                    standalone_pii_detected = True
                    redacted[key] = redact_standalone_pii(key, value)
                else:
                    redacted[key] = value

            is_combinatorial = detect_combinatorial_pii(data_json)
            is_pii = standalone_pii_detected or is_combinatorial

            if is_combinatorial:
                for key in ['name', 'email', 'address', 'ip_address', 'device_id']:
                    if key in redacted and isinstance(redacted[key], str):
                        redacted[key] = redact_combinatorial_pii(key, redacted[key])

            writer.writerow({
                'record_id': record_id,
                'redacted_data_json': json.dumps(redacted, ensure_ascii=False),
                'is_pii': str(is_pii)
            })

    output_file = "redacted_output_sivakumar_amireddi.csv"
    with open(input_csv, newline='', encoding='utf-8') as infile, \
         open(output_file, 'w', newline='', encoding='utf-8') as outfile:

        reader = csv.DictReader(infile)
        reader.fieldnames = [name.strip().replace('\ufeff', '') for name in reader.fieldnames]

        fieldnames = ['record_id', 'redacted_data_json', 'is_pii']
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            record_id = row['record_id']
            try:
                data_json = json.loads(row['data_json'])
            except json.JSONDecodeError:
                print(f"Skipping record_id {record_id}: Invalid JSON")
                continue

            redacted = {}
            standalone_pii_detected = False

            for key, value in data_json.items():
                if not isinstance(value, str):
                    redacted[key] = value
                    continue

                if is_standalone_pii(value):
                    standalone_pii_detected = True
                    redacted[key] = redact_standalone_pii(key, value)
                else:
                    redacted[key] = value

            # Check combinatorial PII after initial redaction
            is_combinatorial = detect_combinatorial_pii(data_json)
            is_pii = standalone_pii_detected or is_combinatorial

            if is_combinatorial:
                for key in ['name', 'email', 'address', 'ip_address', 'device_id']:
                    if key in redacted and isinstance(redacted[key], str):
                        redacted[key] = redact_combinatorial_pii(key, redacted[key])

            writer.writerow({
                'record_id': record_id,
                'redacted_data_json': json.dumps(redacted, ensure_ascii=False),
                'is_pii': str(is_pii)
            })

# ----------------------------
# Entry Point
# ----------------------------
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python Sivakumar_amireddi.py iscp_pii_dataset.csv")
        sys.exit(1)

    input_file = sys.argv[1]
    process_file(input_file)
