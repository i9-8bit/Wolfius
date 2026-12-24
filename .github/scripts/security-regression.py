#!/usr/bin/env python3
"""Static security regression checks for the Wolfius Android proxy.

These checks complement (not replace) runtime TLS interoperability tests.
"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]

def read(path):
    p = ROOT / path
    if not p.is_file():
        raise AssertionError("Required source file is missing: " + path)
    return p.read_text(encoding="utf-8", errors="replace")

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def main():
    native = read("app/src/main/jni/wolfssl_bridge.c")
    client = read("app/src/main/java/io/github/gohoski/wolfius/WolfClient.java")
    manager = read("app/src/main/java/io/github/gohoski/wolfius/MitmKeyStoreManager.java")
    manifest = read("app/src/main/AndroidManifest.xml")
    activity = read("app/src/main/java/io/github/gohoski/wolfius/MainActivity.java")
    assets = ROOT / "app/src/main/assets"

    # A private signing key must never be shipped in an APK asset.
    private_key_assets = []
    if assets.exists():
        for path in assets.rglob("*"):
            if path.is_file() and ("key" in path.name.lower() or "private" in path.name.lower()):
                private_key_assets.append(str(path.relative_to(ROOT)))
    require(not private_key_assets,
            "Private-key-looking assets are still packaged: " + ", ".join(private_key_assets))

    # Outbound TLS must authenticate both the certificate chain and peer identity.
    require("WOLFSSL_VERIFY_NONE" not in native,
            "Trust-all wolfSSL verification mode reappeared")
    require("wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER" in native,
            "Native TLS context is not configured for peer verification")
    require("wolfSSL_CTX_load_verify_buffer" in native,
            "Native upstream CA trust bundle loader is missing")
    trust_start = native.find("Java_io_github_gohoski_wolfius_WolfClient_nativeLoadTrustStore(")
    trust_end = native.find("\nJNIEXPORT", trust_start)
    trust_loader = native[trust_start:trust_end if trust_end >= 0 else len(native)]
    require("if (trustResult != 0)" in manager and "return 0;" in trust_loader
            and "return WOLFSSL_SUCCESS;" not in trust_loader,
            "Native trust-store success code does not match Java's zero-success contract")
    require("wolfSSL_check_domain_name(ssl, host)" in native,
            "DNS hostname verification is missing")
    require("wolfSSL_CTX_free(ctx);" in native and "return 0;" in native,
            "Client context must fail closed when required cipher configuration fails")
    require("caKeyLen > 16384 || leafKeyPkcs8Len > 16384" in native,
            "Native identity loader is missing key input size limits")
    require("caKeyArray == NULL || leafKeyPkcs8Array == NULL" in native,
            "Native identity loader does not reject null JNI key arrays")
    require("keyArrayLen > 16384" in native,
            "Native CA certificate generation is missing its private-key input limit")
    require("initRet = wc_InitRsaKey(&caKey, NULL)" in native,
            "Native CA certificate generation does not check RSA key initialization")
    require("pemLen > 2 * 1024 * 1024" in native,
            "Native upstream trust-bundle loader is missing its size limit")
    require("off > arrayLen || len > arrayLen - off" in native,
            "Native read/write methods do not validate Java byte-array bounds")
    require("ssl == NULL || array == NULL" in native,
            "Native read/write methods do not reject null SSL or byte-array inputs")
    require("strlen(host) > 253" in native,
            "Local certificate generation does not validate hostname length")
    require("wolfSSL_check_ip_address(ssl, host)" in native,
            "IP address verification is missing")
    require("wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME" in native,
            "SNI setup is missing")

    # Each install owns its identity, stored under app-private files.
    require('new File(context.getFilesDir(), "wolfius-identity")' in manager,
            "Identity is not stored under app-private storage")
    require('KeyPairGenerator.getInstance("RSA")' in manager,
            "Per-installation RSA key generation is missing")
    require("caCertificate.getBasicConstraints() < 0" in manager,
            "Persisted CA certificate is not checked for CA capability")
    require("identityCheck.verify(identityProof)" in manager,
            "Persisted CA private key is not checked against its certificate")
    require("out.getFD().sync()" in manager,
            "Persisted identity writes are not synced before atomic rename")
    require("file.length() > 16384" in manager,
            "Persisted identity reads are missing a size limit")
    require("Arrays.fill(caKeyPkcs8Der, (byte) 0)" in manager and
            "Arrays.fill(leafKeyPkcs8Der, (byte) 0)" in manager,
            "Temporary Java private-key byte arrays are not cleared after loading")
    require("nativeGenerateCaCertificate" in manager and "nativeLoadKeys" in manager,
            "Generated CA certificate/key loading path is incomplete")
    require("getCaCertificatePemBytes()" in manager,
            "Root CA installation does not use the generated certificate")
    require("removeLegacyCertificateFromKeyStore(keystore, context, cf)" in manager,
            "Pre-Android-4 BKS migration does not remove the exact legacy shared CA")
    require("MessageDigest.isEqual(installed.getEncoded(), legacyCertificate.getEncoded())" in manager,
            "Legacy CA migration is not restricted to exact certificate matches")
    require('android:allowBackup="false"' in manifest,
            "Android app-data backup is enabled")

    # The app-wide trust-all hostname override must not return.
    require("setDefaultHostnameVerifier" not in activity,
            "App-wide hostname-verification override reappeared")

    # JNI declarations and registration must stay in sync.
    require("nativeGenerateCaCertificate(byte[] caKeyPkcs8Der)" in client,
            "Java declaration for generated CA certificate is missing")
    require("nativeLoadKeys(byte[] caKeyPkcs8Der, byte[] leafKeyPkcs8Der)" in client,
            "Java declaration for generated identity loading is missing")
    require('"nativeGenerateCaCertificate", "([B)[B"' in native,
            "JNI registration for CA certificate generation is missing")
    require('"nativeLoadKeys", "([B[B)I"' in native,
            "JNI registration for identity loading is missing")
    for symbol in (
        "nativeCreateContext", "nativeLoadTrustStore", "nativeCreateSSL",
        "nativeCreateServerContext", "nativeCreateServerSSLFromContext",
        "nativeHandshake", "nativeAccept", "nativeRead", "nativeWrite",
        "nativeFreeSSL", "nativeFreeContext", "nativeGenerateCaCertificate",
        "nativeLoadKeys", "nativeGenerateMitmCert", "nativePeekFirstByte",
        "nativePeekAndParseSNI", "nativeGetOriginalDst"
    ):
        require(native.count("Java_io_github_gohoski_wolfius_WolfClient_" + symbol) >= 2,
                "JNI method is registered but its native definition is missing: " + symbol)
    require(native.count("static byte* gLeafKeyDer = NULL;") == 1
            and native.count("static int gLeafKeyDerLen = 0;") == 1,
            "Native leaf-key globals must be declared exactly once")

    print("Wolfius static security regression checks passed.")

if __name__ == "__main__":
    try:
        main()
    except AssertionError as exc:
        print("SECURITY REGRESSION: " + str(exc), file=sys.stderr)
        sys.exit(1)
