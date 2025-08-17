import base64

class Relay:
    def __init__(self, nickname, identity_b64, digest_b64, publication, ip, orport, dirport):
        self.nickname = nickname
        self.identity_b64 = identity_b64
        self.fingerprint = self._b64_to_hex(identity_b64)
        self.ip = ip
        self.orport = orport
        self.dirport = dirport
        self.digest_b64 = digest_b64
        self.publication = publication
        self.flags = []
        self.tor_version = ""
        self.protocols = {}
        self.bandwidth = 0
        self.unmeasured = 0
        self.exit_policy = ""

    def _b64_to_hex(self, b64_str):
        missing_padding = len(b64_str) % 4
        if missing_padding:
            b64_str += '=' * (4 - missing_padding)
        return base64.b64decode(b64_str).hex().upper()


    def has_flag(self, flag):
        return flag in self.flags
    
    def has_flags(self, flags):
        return all([self.has_flag(flag) for flag in flags])

    def __repr__(self):
        return f"Relay({self.nickname}, {self.flags}, BW={self.bandwidth})"
