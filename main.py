from dataclasses import dataclass

from cert_generation import CertificateGeneration
from key_generation import KeyGeneration
from Cryptodome.PublicKey import RSA

@dataclass
class Infomation():
    productName: str
    licenseeName: str
    fallbackDate: str
    paidUpTo: str
    assigneeName: str = ""
    assigneeEmail: str = ""

class JetBrainsLicenseGenerator:
    def __init__(self, info: Infomation) -> None:
        self.info = info
        self.cert_gen = CertificateGeneration(info.licenseeName)

    def _get_licensePart(self) -> dict:
        try:
            import json
            with open(f"./{self.info.productName}/licensePart.json", "r") as f:
                licensePartJson = json.load(f)
                self.updateMyJson(licensePartJson, self.info)
            return licensePartJson
        except FileNotFoundError as e:
            print("请先运行 `licensePart_generator.py` 生成 licensePart.json 文件")
            exit(1)
        except Exception as e:
            print(f"Error reading license part: {e}")
            exit(1)
        
    @staticmethod
    def updateMyJson(licensePartJson: dict, licenseInfo: Infomation):
        licensePartJson["licenseeName"] = licenseInfo.licenseeName
        licensePartJson["assigneeName"] = licenseInfo.assigneeName
        licensePartJson["assigneeEmail"] = licenseInfo.assigneeEmail
        for product in licensePartJson.get("products", []):
            product["fallbackDate"] = licenseInfo.fallbackDate
            product["paidUpTo"] = licenseInfo.paidUpTo


    def run(self, renew: bool = False) -> None:
        if renew:
            cert, private_bytes, public_bytes = self.cert_gen.generate_cert_and_key()
        else:
            cert, private_bytes, public_bytes = self.cert_gen.load_cert_and_key()
        private_key = RSA.import_key(private_bytes)
        self.key_gen = KeyGeneration(cert, private_key)
        my_licensePart = self._get_licensePart()
        licenseKey = self.key_gen.get_license_key(my_licensePart)
        sig_val, fake_result = self.key_gen.get_result_args()
        power_config = self.key_gen.power_config(sig_val, fake_result)

        # 输出结果
        self._ouput_results(licenseKey, power_config)

    def _ouput_results(self, licenseKey: str, power_config: str) -> None:
        print("License Key:")
        print(licenseKey)
        print("\nResult Config:")
        print(power_config)
        with open(f"./{self.info.productName}/my-jetbra-key.txt", "w") as f:
            f.write(licenseKey)
        with open(f"./{self.info.productName}/power.conf", "w") as f:
            f.write(power_config)
        print(f"\nLicense key and power config have been saved to ./{self.info.productName}/")


if __name__ == "__main__":
    info = Infomation(
        productName="idea",
        licenseeName="TanKimzeg",
        fallbackDate="2030-12-31",
        paidUpTo="2030-12-31",
        assigneeName="",
        assigneeEmail=""
    )
    generator = JetBrainsLicenseGenerator(info)
    generator.run()

