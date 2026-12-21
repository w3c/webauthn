from cryptography import x509
from cryptography.hazmat.primitives import serialization

from webauthn_test_vectors_util import gen_ca_cert, gen_att_cert, gen_rand_idx, next_prand


class FidoAaguidExtension(x509.CustomExtensionType[bytes]):
    oid = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")


class FidoFirmwareVersionExtension(x509.CustomExtensionType[int]):
    oid = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.5")


def main():
    att_ca_cert, att_ca_key = gen_ca_cert()
    gen_rand = gen_rand_idx('webauthn#sctn-packed-attestation-cert-requirements')
    aaguid = next_prand(gen_rand, 'aaguid', 16)

    def modify_cert_builder(cert_builder):
        return (cert_builder
            .add_extension(FidoAaguidExtension(aaguid), critical=False)
            .add_extension(FidoFirmwareVersionExtension(42), critical=False)
        )
    att_cert, att_key = gen_att_cert(att_ca_cert, att_ca_key, gen_rand, modify_cert_builder)
    att_cert_pem = att_cert.public_bytes(serialization.Encoding.PEM).decode('utf-8')

    print("<!-- GENERATED CONTENT: Use test-vectors/packed-attestation-cert-example.py -->")
    print(f'''~~~ pem
{att_cert_pem}~~~''')
    print("<!-- END GENERATED CONTENT: Use test-vectors/packed-attestation-cert-example.py -->")


if __name__ == '__main__':
    main()
