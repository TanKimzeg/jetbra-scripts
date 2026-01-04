import base64
from pathlib import Path

from Cryptodome.Hash import SHA1, SHA256
from Cryptodome.PublicKey import RSA
from Cryptodome.Signature import pkcs1_15
from Cryptodome.Util.asn1 import DerSequence, DerObjectId, DerNull, DerOctetString
from Cryptodome.Util.number import ceil_div
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


class KeyGeneration():
    public_key: RSAPublicKey
    def __init__(self, cert: x509.Certificate, private_key: RSA.RsaKey) -> None:
        self.cert = cert
        self.certBase64 = base64.b64encode(cert.public_bytes(encoding=serialization.Encoding.DER)).decode('utf-8')
        if not isinstance(self.cert.public_key(), RSAPublicKey):
            raise TypeError("Certificate public key is not of type RSAPublicKey")
        self.public_key = self.cert.public_key() # type: ignore
        self.private_key = private_key

    # noinspection PyTypeChecker
    @staticmethod
    def pkcs15_encode(msg_hash, emLen, with_hash_parameters=True):
        """
        Implement the ``EMSA-PKCS1-V1_5-ENCODE`` function, as defined
        :param msg_hash: hash object
        :param emLen: int
        :param with_hash_parameters: bool
        :return: An ``emLen`` byte long string that encodes the hash.
        """
        digestAlgo = DerSequence([DerObjectId(msg_hash.oid)])

        if with_hash_parameters:
            digestAlgo.append(DerNull())

        digest = DerOctetString(msg_hash.digest())
        digestInfo = DerSequence([
            digestAlgo,
            digest
        ]).encode()

        # We need at least 11 bytes for the remaining data: 3 fixed bytes and
        # at least 8 bytes of padding).
        if emLen < len(digestInfo) + 11:
            raise TypeError(f"Selected hash algorithm has a too long digest ({len(digestInfo)} bytes).")
        PS = b'\xFF' * (emLen - len(digestInfo) - 3)
        return b'\x00\x01' + PS + b'\x00' + digestInfo

    def get_result_args(self) -> tuple[int, int]:
        sign = int.from_bytes(self.cert.signature, byteorder="big", )
        public_key = self.cert.public_key()
        assert isinstance(public_key, RSAPublicKey)
        modBits = public_key.key_size
        digest_cert = SHA256.new(self.cert.tbs_certificate_bytes)
        fake_result = int.from_bytes(self.pkcs15_encode(digest_cert, ceil_div(modBits, 8)), byteorder='big', signed=False)
        return sign, fake_result


    def get_license_key(self, licensePartJson: dict) -> str:
        import json
        licensePart = json.dumps(licensePartJson, separators=(',', ':'), ensure_ascii=False)

        digest = SHA1.new(licensePart.encode('utf-8'))
        # 使用私钥对HASH值进行签名
        signature = pkcs1_15.new(self.private_key).sign(digest)

        sig_results = base64.b64encode(signature)
        licensePartBase64 = base64.b64encode(bytes(licensePart.encode('utf-8')))
        self.public_key.verify(
            signature=base64.b64decode(sig_results),
            data=base64.b64decode(licensePartBase64),
            padding=padding.PKCS1v15(),
            algorithm=hashes.SHA1(),
        )
        licenseId: str = licensePartJson["licenseId"]
        licenseKey = licenseId + "-" + licensePartBase64.decode('utf-8') + "-" + sig_results.decode('utf-8') + "-" + self.certBase64
        return licenseKey

    @staticmethod
    def result_config(sign: int, fake_result: int) -> str:
        return (f"""
[Result]
EQUAL,{sign},65537,"""
        + f"860106576952879101192782278876319243486072481962999610484027161162448933268423045647258145695082284265933019120714643752088997312766689988016808929265129401027490891810902278465065056686129972085119605237470899952751915070244375173428976413406363879128531449407795115913715863867259163957682164040613505040314747660800424242248055421184038777878268502955477482203711835548014501087778959157112423823275878824729132393281517778742463067583320091009916141454657614089600126948087954465055321987012989937065785013284988096504657892738536613208311013047138019418152103262155848541574327484510025594166239784429845180875774012229784878903603491426732347994359380330103328705981064044872334790365894924494923595382470094461546336020961505275530597716457288511366082299255537762891238136381924520749228412559219346777184174219999640906007205260040707839706131662149325151230558316068068139406816080119906833578907759960298749494098180107991752250725928647349597506532778539709852254478061194098069801549845163358315116260915270480057699929968468068015735162890213859113563672040630687357054902747438421559817252127187138838514773245413540030800888215961904267348727206110582505606182944023582459006406137831940959195566364811905585377246353"
        + f"->{fake_result}")