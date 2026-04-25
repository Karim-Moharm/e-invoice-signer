using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Ess;

var listener = new HttpListener();
listener.Prefixes.Add("http://localhost:8080/");
listener.Start();
Console.WriteLine(">>> Signer Bridge Running (Fixed Native Mode)...");

while (true)
{
    var context = await listener.GetContextAsync();
    if (context.Request.HttpMethod == "OPTIONS") {
        context.Response.AddHeader("Access-Control-Allow-Origin", "*");
        context.Response.AddHeader("Access-Control-Allow-Headers", "*");
        context.Response.Close();
        continue;
    }

    try {
        using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
        var jsonString = await reader.ReadToEndAsync();
        using var doc = JsonDocument.Parse(jsonString);
        
        // Receive base64 bytes from Python (matches our updated services.py)
        var bytesB64 = doc.RootElement.GetProperty("bytes").GetString()!;
        byte[] dataToSign = Convert.FromBase64String(bytesB64);

        // 1. Find certificate
        X509Store store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly);
        X509Certificate2? foundCert = null;
        foreach (var cert in store.Certificates) {
            if (cert.HasPrivateKey && (cert.Subject.Contains("201037025") || cert.Issuer.Contains("Egypt Trust"))) {
                foundCert = cert;
                break;
            }
        }
        store.Close();
        if (foundCert == null) throw new Exception("Certificate not found");

        // 2. Build SigningCertificateV2 attribute
        byte[] certHash;
        using (var sha256 = SHA256.Create()) { certHash = sha256.ComputeHash(foundCert.RawData); }
        
        var bcCert = Org.BouncyCastle.Security.DotNetUtilities.FromX509Certificate(foundCert);
        var sha256AlgId = new Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier(Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers.IdSha256);
        var issuerSerial = new Org.BouncyCastle.Asn1.X509.IssuerSerial(
            new Org.BouncyCastle.Asn1.X509.GeneralNames(new Org.BouncyCastle.Asn1.X509.GeneralName(bcCert.IssuerDN)), 
            new DerInteger(bcCert.SerialNumber)
        );
        var essCertId = new EssCertIDv2(sha256AlgId, certHash, issuerSerial);
        var signingCertV2 = new SigningCertificateV2(new[] { essCertId });

        // 3. Build Native CMS Detached
        ContentInfo content = new ContentInfo(new Oid("1.2.840.113549.1.7.5"), dataToSign);
        SignedCms cms = new SignedCms(content, true); // true = detached

        CmsSigner signer = new CmsSigner(foundCert);
        signer.DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"); // SHA-256
        signer.IncludeOption = X509IncludeOption.EndCertOnly;

        // 4. Add SigningCertificateV2 attribute (OID 1.2.840.113549.1.9.16.2.47)
        signer.SignedAttributes.Add(new Pkcs9SigningTime(DateTime.UtcNow.AddMinutes(-3)));
        
        signer.SignedAttributes.Add(new Pkcs9AttributeObject(
            new Oid("1.2.840.113549.1.9.16.2.47"),
            signingCertV2.GetEncoded()
        ));

        // 5. Sign
        cms.ComputeSignature(signer);
        var signature = Convert.ToBase64String(cms.Encode());

        Console.WriteLine($">>> Signature OK (Native) — len: {signature.Length}");

        var responseData = JsonSerializer.Serialize(new { signature_value = signature });
        context.Response.AddHeader("Access-Control-Allow-Origin", "*");
        context.Response.ContentType = "application/json";
        await context.Response.OutputStream.WriteAsync(Encoding.UTF8.GetBytes(responseData));

    } catch (Exception ex) {
        Console.WriteLine("ERROR: " + ex.Message);
        context.Response.StatusCode = 500;
        context.Response.AddHeader("Access-Control-Allow-Origin", "*");
        await context.Response.OutputStream.WriteAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { error = ex.Message })));
    }
    context.Response.Close();
}
