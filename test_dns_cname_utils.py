import unittest

from dns_cname_utils import extract_valid_ips


type_CNAME = 5
type_A = 1


class _DNSRRStub:
    def __init__(self, rrname, rr_type, rdata, payload=None):
        self.rrname = rrname.encode()
        self.type = rr_type
        if rr_type == type_CNAME:
            self.rdata = rdata.encode()
        else:
            self.rdata = rdata
        self.payload = payload


class _DNSStub:
    def __init__(self, answers):
        self.ancount = len(answers)
        self.an = self._build_chain(answers)

    @staticmethod
    def _build_chain(answers):
        next_rr = None
        for rrname, rr_type, rdata in reversed(answers):
            next_rr = _DNSRRStub(rrname, rr_type, rdata, next_rr)
        return next_rr


class ExtractValidIpsTests(unittest.TestCase):
    def test_accepts_cname_target_ips(self):
        dns_response = _DNSStub(
            [
                ("alias.example.", type_CNAME, "target.example."),
                ("target.example.", type_A, "1.2.3.4"),
                ("other.example.", type_A, "5.6.7.8"),
            ]
        )

        self.assertEqual(extract_valid_ips(dns_response), ["1.2.3.4"])

    def test_includes_non_zero_as_without_cname(self):
        dns_response = _DNSStub(
            [
                ("host.example.", type_A, "10.0.0.1"),
                ("host.example.", type_A, "0.0.0.0"),
                ("other.example.", type_A, "10.0.0.2"),
            ]
        )

        self.assertEqual(extract_valid_ips(dns_response), ["10.0.0.1", "10.0.0.2"])


if __name__ == "__main__":
    unittest.main()
