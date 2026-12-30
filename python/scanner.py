"""Your scanner. This example only finds the EICAR test file: replace the class Engine."""

import packstation

# In two parts, so that virus scanners leave this file alone.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
ZIP = b"PK\x03\x04"  # also Office documents. It can start behind other data.
ARCHIVES = (b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"BZh", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"%PDF")


class Engine:
    def version(self):
        # Change the versions only when the engine or its signatures change. Without signature_time (RFC 3339, for example
        # "2027-01-31T06:00:00Z"), set maxSignatureAge to any in the policy.
        return {"engine_version": "example"}

    def tests(self):
        # If your scanner doesn't look for malware, or for more than that, return files that it knows, such as
        # [packstation.test("card-number", b"Card 4111 1111 1111 1111", "SUSPICIOUS")].
        raise packstation.NoTests

    def scan(self, file):
        # A file can have several GB, so this reads it in parts. If your engine needs a path, write the parts to a
        # tempfile.NamedTemporaryFile first.
        end, virus, archive = b"", False, False
        while part := file.read():
            text = end + part  # with the end of the part before: a match can be in both
            archive = archive or ZIP in text or (not end and part.startswith(ARCHIVES))
            virus = virus or EICAR in text
            end = text[-len(EICAR) :]
        if virus:
            return packstation.malicious("EICAR test file")
        if archive:
            return packstation.unknown("An archive or a document that the example can't open")
        return packstation.clean()


if __name__ == "__main__":
    packstation.serve(Engine())
