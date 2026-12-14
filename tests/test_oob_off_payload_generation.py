import unittest

from modules.payload_generator import PayloadGenerator


class OobOffPayloadGenerationTests(unittest.TestCase):
    def test_disable_oob_skips_external_callback_payloads_in_generate_all(self):
        gen = PayloadGenerator(oob_domain="oob.test", enable_oob_payloads=False)
        payloads = gen.generate_all_payloads(protocols=["http"])
        cats = {p.get("category") for p in payloads}
        self.assertNotIn("external_callback", cats)
        self.assertNotIn("filter_bypass", cats)

    def test_disable_oob_skips_external_callback_in_generate_for_param_url_keywords(self):
        gen = PayloadGenerator(oob_domain="oob.test", enable_oob_payloads=False)
        payloads = gen.generate_for_param(
            param_name="url",
            param_value="http://example.com",
            unique_id="sess000",
            protocols=["http"],
        )
        cats = {p.get("category") for p in payloads}
        self.assertNotIn("external_callback", cats)

    def test_disable_oob_skips_filter_bypass_in_generate_for_param_file_keywords(self):
        gen = PayloadGenerator(oob_domain="oob.test", enable_oob_payloads=False)
        payloads = gen.generate_for_param(
            param_name="file",
            param_value="whatever",
            unique_id="sess000",
            protocols=["http"],
        )
        cats = {p.get("category") for p in payloads}
        self.assertNotIn("filter_bypass", cats)


if __name__ == "__main__":
    unittest.main()

