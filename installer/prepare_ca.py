"""Export only the explicitly pinned public school TLS root from the agent trust bundle."""
import hashlib
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID

def export_root(bundle, pin):
    if not re.fullmatch('[a-f0-9]{64}', pin) or b'PRIVATE KEY' in bundle:
        raise ValueError('Invalid SHA256 or unsafe PEM bundle')
    for cert in x509.load_pem_x509_certificates(bundle):
        der=cert.public_bytes(Encoding.DER)
        if hashlib.sha256(der).hexdigest()!=pin:
            continue
        cert.verify_directly_issued_by(cert)
        try:
            bc=cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            usage=cert.extensions.get_extension_for_class(x509.KeyUsage).value
            eku=cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound as exc:
            raise ValueError('Missing school root constraints') from exc
        if not (bc.ca and bc.path_length in (0,1) and usage.key_cert_sign and
                list(eku)==[ExtendedKeyUsageOID.SERVER_AUTH] and
                cert.not_valid_before_utc <= datetime.now(timezone.utc) < cert.not_valid_after_utc):
            raise ValueError('Expected a valid TLS-server-only school root')
        return der
    raise ValueError('Pinned school root not found')

if __name__=='__main__':
    Path(sys.argv[2]).write_bytes(export_root(Path('cert.pem').read_bytes(),sys.argv[1]))
