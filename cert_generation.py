import datetime

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


class CertificateGeneration():
    def __init__(self, name: str) -> None:
        self.name = name
        today = datetime.datetime.today()
        self.today = today
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )
        self.builder = self._get_cert_builder()

    def _get_cert_builder(self) -> x509.CertificateBuilder:
        one_day = datetime.timedelta(days=1)
        ten_years = datetime.timedelta(days=3650)
        yesterday = self.today - one_day
        tomorrow = self.today + ten_years

        builder = x509.CertificateBuilder()
        builder = builder.subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f'{self.name}-from-{self.today.strftime("%Y-%m-%d")}'),
        ]))
        builder = builder.issuer_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, 'JetProfile CA'),
        ]))
        builder = builder.not_valid_before(yesterday)
        builder = builder.not_valid_after(tomorrow)
        builder = builder.serial_number(x509.random_serial_number())
        public_key = self.private_key.public_key()
        builder = builder.public_key(public_key)
        return builder


    def get_my_cert(self) -> x509.Certificate:
        certificate = self.builder.sign(
            private_key=self.private_key, algorithm=hashes.SHA256(),
            backend=default_backend()
        )
        return certificate

    def dump_cert_and_key(self) -> tuple[bytes, bytes]:
        private_bytes = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption())
        certificate = self.get_my_cert()
        public_bytes = certificate.public_bytes(
            encoding=serialization.Encoding.PEM)
        
        return private_bytes, public_bytes
