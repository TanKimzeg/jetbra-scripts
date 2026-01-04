import base64
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

class licensePartGenerator():
    def __init__(self, productName: str) -> None:
        self.productName = productName

    def _extract_parts(self, key: str) -> tuple[str, str, str, str]:
        # 从右边分 3 次，保证不受 licenseId 中可能包含 '-' 的影响
        parts = key.rsplit('-', 3)
        if len(parts) != 4:
            raise ValueError("Key 格式不对，无法解析为 4 段，而是 {} 段。".format(len(parts)))
        return parts[0], parts[1], parts[2], parts[3]

    def read_external_key(self) -> str:
        external_key_path = Path(f"./{self.productName}/jetbra-key.txt")
        if not external_key_path.exists():
            print(f"请先确保存在 {external_key_path} 文件以提取 licensePart 信息。")
            exit(1)
        with open(external_key_path, "r") as f:
            external_key = f.read().strip()
        return external_key

    def dump_licenseId_and_part(self, licenseId: str, licensePart: str) -> None:
        import json
        with open(f"./{self.productName}/licensePart.json", "w") as f:
            licensePartJson = json.loads(licensePart)
            json.dump(licensePartJson, f, indent=4)
        with open(f"./{self.productName}/licenseId.txt", "w") as f:
            f.write(licenseId)

    def run(self) -> None:
        external_key = self.read_external_key()
        licenseId, licensePart_b64, sig_b64, cert_b64 = self._extract_parts(external_key)

        licensePart_bytes = base64.b64decode(licensePart_b64)
        # 若要验证签名（可选），需要加载证书（cert_b64 是 PEM/DER base64？）
        # 你的原代码里 certBase64 看起来是 DER/PEM 编码的 base64 blob （注意：若是 PEM 已经含 -----BEGIN，直接加载 PEM 文件）
        # 这里假设 cert_b64 是 DER 的 base64（比如直接 base64 编码的证书内容）
        cert_der = base64.b64decode(cert_b64)
        cert = x509.load_der_x509_certificate(cert_der)
        public_key = cert.public_key()
        assert isinstance(public_key, RSAPublicKey)

        sig = base64.b64decode(sig_b64)

        # 验证签名（原代码签名时用的是 SHA1），签名的输入是 licensePart 的原始字节
        public_key.verify(
            sig,
            licensePart_bytes,
            padding.PKCS1v15(),
            hashes.SHA1()
        )
        # 解码 licensePart
        licensePart = licensePart_bytes.decode('utf-8')
        print("licenseId:", licenseId)
        print("licensePart (原文):", licensePart)
        self.dump_licenseId_and_part(licenseId, licensePart)

if __name__ == "__main__":
    productName = "idea"  # 根据需要修改产品名称，并将 `jetbra-key.txt` 放在对应目录下
    license_part_gen = licensePartGenerator(productName)
    license_part_gen.run()
