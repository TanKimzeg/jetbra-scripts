import datetime

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


class CertificateGeneration():
    def __init__(self, name: str) -> None:
        self.name = name

    def _get_cert_builder(self, private_key: rsa.RSAPrivateKey) -> x509.CertificateBuilder:
        today = datetime.datetime.today()
        one_day = datetime.timedelta(days=1)
        ten_years = datetime.timedelta(days=3650)
        yesterday = today - one_day
        tomorrow = today + ten_years

        builder = x509.CertificateBuilder()
        builder = builder.subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f'{self.name}-from-{today.strftime("%Y-%m-%d")}'),
        ]))
        builder = builder.issuer_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, 'JetProfile CA'),
        ]))
        builder = builder.not_valid_before(yesterday)
        builder = builder.not_valid_after(tomorrow)
        builder = builder.serial_number(x509.random_serial_number())
        public_key = private_key.public_key()
        builder = builder.public_key(public_key)
        return builder


    def generate_cert_and_key(self) -> tuple[x509.Certificate, bytes, bytes]:
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )
        self.builder = self._get_cert_builder(private_key)
        certificate = self.builder.sign(
            private_key=private_key, algorithm=hashes.SHA256(),
            backend=default_backend()
        )
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption())
        public_bytes = certificate.public_bytes(
            encoding=serialization.Encoding.PEM)
        
        with open(f"./my-cert.pem", "wb") as f:
            f.write(public_bytes)
        with open(f"./my-key.pem", "wb") as f:
            f.write(private_bytes)
        return certificate, private_bytes, public_bytes

    
    def load_cert_and_key(self) -> tuple[x509.Certificate, bytes, bytes]:
        try:
            with open(f"./my-cert.pem", "rb") as f:
                public_bytes = f.read()
            with open(f"./my-key.pem", "rb") as f:
                private_bytes = f.read()
            certificate = x509.load_pem_x509_certificate(public_bytes, default_backend())
            return certificate, private_bytes, public_bytes
        except FileNotFoundError:
            print("证书或密钥文件未找到，正在生成新的证书和密钥...")
            return self.generate_cert_and_key()
