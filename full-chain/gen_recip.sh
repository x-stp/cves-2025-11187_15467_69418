#!/bin/bash
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"
echo "y0u d1d 1t" > plaintext.txt
$OPENSSL_BIN cms -encrypt -in plaintext.txt -outform DER -out valid.der server_cert.pem
$OPENSSL_BIN asn1parse -in valid.der -inform DER > asn1.txt
OFFSET=$(grep ": SET" asn1.txt | head -n 1 | cut -d':' -f1)
HL=$(grep ": SET" asn1.txt | head -n 1 | sed 's/.*hl= *\([0-9]*\).*/\1/')
LEN=$(grep ": SET" asn1.txt | head -n 1 | sed 's/.*l= *\([0-9]*\).*/\1/')
echo "Found RecipientInfos SET at Oofset: $OFFSET, HL: $HL, LEN: $LEN"

python3 -c "
import sys
with open('valid.der', 'rb') as f:
    data = f.read()
    offset = int('$OFFSET')
    hl = int('$HL')
    length = int('$LEN')
    blob = data[offset : offset + hl + length]
    with open('recipient_infos.bin', 'wb') as out:
        out.write(blob)
    print(f'Extracted {len(blob)} bytes to recipient_infos.bin')
"
