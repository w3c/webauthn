import math

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from fido2 import cose

from webauthn_test_vectors_util import (
    DEFAULT_ORIGIN,
    gen_android_key_attestation,
    gen_apple_attestation,
    gen_assertion,
    gen_assertion,
    gen_ca_cert,
    gen_fido_u2f_attestation,
    gen_none_attestation,
    gen_packed_attestation,
    gen_packed_self_attestation,
    gen_rand_idx,
    gen_tpm_attestation,
    next_prand,
)

def test_vectors_none_ecdsa(
        description,
        info,
        private_key_length,
        crv,
        cose_class,
        credential_id_length=32,
        challenge_length=32,
        origin=DEFAULT_ORIGIN,
        cross_origin=False,
        add_top_origin=False,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    pri_key = ec.derive_private_key(int.from_bytes(next_prand(gen_rand, "credential_private_key", private_key_length), 'big'), crv)
    public_key = cose_class.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_none_attestation(gen_rand, challenge, credential_id_length, public_key, origin=origin, cross_origin=cross_origin, add_top_origin=add_top_origin)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [ec.ECDSA(cose_class._HASH_ALG, deterministic_signing=True)],
        cross_origin=cross_origin,
        add_top_origin=add_top_origin,
    )
    print('</xmp>')


def test_vectors_packed_self_ecdsa(
        description,
        info,
        private_key_length,
        crv,
        cose_class,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    pri_key = ec.derive_private_key(int.from_bytes(next_prand(gen_rand, "credential_private_key", private_key_length), 'big'), crv)
    public_key = cose_class.from_cryptography_key(pri_key.public_key())

    att_obj, client_data = gen_packed_self_attestation(gen_rand, challenge, credential_id_length, pri_key, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [ec.ECDSA(cose_class._HASH_ALG, deterministic_signing=True)],
    )
    print('</xmp>')


def test_vectors_packed_ecdsa(
        description,
        info,
        att_ca_cert,
        att_ca_key,
        private_key_length,
        crv,
        cose_class,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    pri_key = ec.derive_private_key(int.from_bytes(next_prand(gen_rand, "credential_private_key", private_key_length), 'big'), crv)
    public_key = cose_class.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_packed_attestation(att_ca_cert, att_ca_key, gen_rand, challenge, credential_id_length, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [ec.ECDSA(cose_class._HASH_ALG, deterministic_signing=True)],
    )
    print('</xmp>')


def test_vectors_packed_rsa(
        description,
        info,
        att_ca_cert,
        att_ca_key,
        cose_class,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()

    print("; The two smallest Mersenne primes 2^p - 1 where p >= 1024")
    pri_key_p = 2**1279 - 1
    pri_key_q = 2**2203 - 1
    print(f"private_key_p = 2^1279 - 1 = h'{int.to_bytes(pri_key_p, math.ceil(1279/8)).hex()}'")
    print(f"private_key_q = 2^2203 - 1 = h'{int.to_bytes(pri_key_q, math.ceil(2203/8)).hex()}'")
    pub_key_e = 65537
    pri_key_d = rsa.rsa_recover_private_exponent(pub_key_e, pri_key_p, pri_key_q)
    pri_key = rsa.RSAPrivateNumbers(
        p=pri_key_p,
        q=pri_key_q,
        d=pri_key_d,
        dmp1=rsa.rsa_crt_dmp1(pri_key_d, pri_key_p),
        dmq1=rsa.rsa_crt_dmq1(pri_key_d, pri_key_q),
        iqmp=rsa.rsa_crt_iqmp(pri_key_p, pri_key_q),
        public_numbers=rsa.RSAPublicNumbers(e=pub_key_e, n=pri_key_p * pri_key_q)
    ).private_key()
    public_key = cose_class.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_packed_attestation(att_ca_cert, att_ca_key, gen_rand, challenge, credential_id_length, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [padding.PKCS1v15(), cose_class._HASH_ALG],
    )
    print('</xmp>')


def test_vectors_packed_eddsa(
        description,
        info,
        att_ca_cert,
        att_ca_key,
        cose_class,
        cryptography_prikey_class,
        private_key_length,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()

    pri_key = cryptography_prikey_class.from_private_bytes(next_prand(gen_rand, "private_key", private_key_length))
    public_key = cose_class.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_packed_attestation(att_ca_cert, att_ca_key, gen_rand, challenge, credential_id_length, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [],
    )
    print('</xmp>')


def test_vectors_fido_u2f(
        description,
        info,
        att_ca_cert, att_ca_key,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()

    pri_key = ec.derive_private_key(int.from_bytes(next_prand(gen_rand, "credential_private_key", 32), 'big'), ec.SECP256R1())
    public_key = cose.ES256.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_fido_u2f_attestation(att_ca_cert, att_ca_key, gen_rand, challenge, credential_id_length, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [ec.ECDSA(cose.ES256._HASH_ALG, deterministic_signing=True)],
    )
    print('</xmp>')


def test_vectors_tpm_ecdsa(
        description,
        info,
        att_ca_cert,
        att_ca_key,
        private_key_length,
        crv,
        cose_class,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()

    pri_key = ec.derive_private_key(int.from_bytes(next_prand(gen_rand, "credential_private_key", private_key_length), 'big'), crv)
    public_key = cose_class.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_tpm_attestation(att_ca_cert, att_ca_key, gen_rand, challenge, credential_id_length, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [ec.ECDSA(cose_class._HASH_ALG, deterministic_signing=True)],
    )
    print('</xmp>')


def test_vectors_android_key_ecdsa(
        description,
        info,
        att_ca_cert, att_ca_key,
        private_key_length,
        crv,
        cose_class,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()

    pri_key = ec.derive_private_key(int.from_bytes(next_prand(gen_rand, "credential_private_key", private_key_length), 'big'), crv)
    public_key = cose_class.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_android_key_attestation(att_ca_cert, att_ca_key, gen_rand, challenge, credential_id_length, pri_key, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [ec.ECDSA(cose_class._HASH_ALG, deterministic_signing=True)],
    )
    print('</xmp>')


def test_vectors_apple_ecdsa(
        description,
        info,
        att_ca_cert, att_ca_key,
        private_key_length,
        crv,
        cose_class,
        credential_id_length=32,
        challenge_length=32,
):
    print()
    print()
    print(description)
    print()
    print('[=registration ceremony|Registration=]:')
    print('<xmp class="example" highlight="cddl">')
    gen_rand = gen_rand_idx(info)

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()

    pri_key = ec.derive_private_key(int.from_bytes(next_prand(gen_rand, "credential_private_key", private_key_length), 'big'), crv)
    public_key = cose_class.from_cryptography_key(pri_key.public_key())
    att_obj, client_data = gen_apple_attestation(att_ca_cert, att_ca_key, gen_rand, challenge, credential_id_length, pri_key, public_key)

    print('</xmp>')
    print()
    print('[=authentication ceremony|Authentication=]:')
    print('<xmp class="example" highlight="cddl">')

    challenge = next_prand(gen_rand, "challenge", challenge_length)
    print()
    gen_assertion(
        gen_rand,
        att_obj.auth_data.flags & 0x08,
        challenge,
        pri_key,
        [ec.ECDSA(cose_class._HASH_ALG, deterministic_signing=True)],
    )
    print('</xmp>')


def main():
    print("<!-- GENERATED CONTENT: Use test-vectors/webauthn-test-vectors.py -->")
    print('''## Attestation trust root certificate ## {#sctn-test-vectors-attestation-root-cert}

All examples that include [=attestation=] use the attestation trust root certificate
given as `attestation_ca_cert` below, encoded in X.509 DER [[RFC5280]]:

<xmp class="example" highlight="cddl">''')
    att_ca_cert, att_ca_key = gen_ca_cert()
    print('</xmp>')

    test_vectors_none_ecdsa(
        "## ES256 Credential with No Attestation ## {#sctn-test-vectors-none-es256}",
        'none.ES256',
        32,
        ec.SECP256R1(),
        cose.ES256,
    )

    test_vectors_packed_self_ecdsa(
        "## ES256 Credential with Self Attestation ## {#sctn-test-vectors-packed-self-es256}",
        'packed-self.ES256',
        32,
        ec.SECP256R1(),
        cose.ES256,
    )

    # test_vectors_none_ecdsa(
    #     '## ES256 Credential with subdomain origin ## {#sctn-test-vectors-none-es256-subdomain-origin}',
    #     'none.ES256.subdomain-origin',
    #     32,
    #     ec.SECP256R1(),
    #     cose.ES256,
    #     origin="https://sub.example.org",
    # )

    test_vectors_none_ecdsa(
        '## ES256 Credential with "crossOrigin": true in clientDataJSON ## {#sctn-test-vectors-none-es256-crossOrigin}',
        'none.ES256.crossOrigin',
        32,
        ec.SECP256R1(),
        cose.ES256,
        cross_origin=True,
        add_top_origin=False,
    )

    test_vectors_none_ecdsa(
        '## ES256 Credential with "topOrigin" in clientDataJSON ## {#sctn-test-vectors-none-es256-topOrigin}',
        'none.ES256.topOrigin',
        32,
        ec.SECP256R1(),
        cose.ES256,
        cross_origin=True,
        add_top_origin=True,
    )

    test_vectors_none_ecdsa(
        "## ES256 Credential with very long credential ID ## {#sctn-test-vectors-none-es256-long-credential-id}",
        'none.ES256.long-credential-id',
        32,
        ec.SECP256R1(),
        cose.ES256,
        credential_id_length=1023,
    )

    test_vectors_packed_ecdsa(
        "## Packed Attestation with ES256 Credential ## {#sctn-test-vectors-packed-es256}",
        'packed.ES256',
        att_ca_cert, att_ca_key,
        32,
        ec.SECP256R1(),
        cose.ES256,
    )
    test_vectors_packed_ecdsa(
        "## Packed Attestation with ES384 Credential ## {#sctn-test-vectors-packed-es384}",
        'packed.ES384',
        att_ca_cert, att_ca_key,
        48,
        ec.SECP384R1(),
        cose.ES384,
    )
    test_vectors_packed_ecdsa(
        "## Packed Attestation with ES512 Credential ## {#sctn-test-vectors-packed-es512}",
        'packed.ES512',
        att_ca_cert, att_ca_key,
        65,
        ec.SECP521R1(),
        cose.ES512,
        challenge_length=128,
    )
    test_vectors_packed_rsa(
        "## Packed Attestation with RS256 Credential ## {#sctn-test-vectors-packed-rs256}",
        'packed.RS256',
        att_ca_cert, att_ca_key,
        cose.RS256,
    )
    test_vectors_packed_eddsa(
        "## Packed Attestation with Ed25519 Credential ## {#sctn-test-vectors-packed-eddsa}",
        'packed.EdDSA',
        att_ca_cert, att_ca_key,
        cose.EdDSA,
        ed25519.Ed25519PrivateKey,
        32,
    )
    test_vectors_packed_eddsa(
        "## Packed Attestation with Ed448 Credential ## {#sctn-test-vectors-packed-ed448}",
        'packed.Ed448',
        att_ca_cert, att_ca_key,
        cose.Ed448,
        ed448.Ed448PrivateKey,
        57,
    )

    test_vectors_tpm_ecdsa(
        "## TPM Attestation with ES256 Credential ## {#sctn-test-vectors-tpm-es256}",
        'tpm.ES256',
        att_ca_cert, att_ca_key,
        32,
        ec.SECP256R1(),
        cose.ES256,
    )

    test_vectors_android_key_ecdsa(
        "## Android Key Attestation with ES256 Credential ## {#sctn-test-vectors-android-key-es256}",
        'android-key.ES256',
        att_ca_cert, att_ca_key,
        32,
        ec.SECP256R1(),
        cose.ES256,
    )

    test_vectors_apple_ecdsa(
        "## Apple Anonymous Attestation with ES256 Credential ## {#sctn-test-vectors-apple-es256}",
        'apple.ES256',
        att_ca_cert, att_ca_key,
        32,
        ec.SECP256R1(),
        cose.ES256,
    )

    test_vectors_fido_u2f(
        "## FIDO U2F Attestation with ES256 Credential ## {#sctn-test-vectors-fido-u2f-es256}",
        'fido-u2f.ES256',
        att_ca_cert, att_ca_key,
    )

    print("<!-- END GENERATED CONTENT: Use test-vectors/webauthn-test-vectors.py -->")


if __name__ == '__main__':
    main()
