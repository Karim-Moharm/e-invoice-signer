import base64
import win32crypt
import win32cert
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

@app.route('/sign', methods=['POST'])
def sign():
    try:
        data = request.json.get('canonical_string').encode('utf-8')
        
        # 1. Open the Windows Certificate Store
        store = win32cert.CertOpenStore(win32cert.CERT_STORE_PROV_SYSTEM, 0, None, 
                                        win32cert.CERT_SYSTEM_STORE_CURRENT_USER, "My")
        
        # 2. Find your Egyptian Tax certificate
        # We look for the one that has your Tax ID or Company Name
        cert = None
        for c in store.CertEnumCertificatesInStore():
            # Check if it's the right certificate (you can filter by name here)
            # For now, we take the first one that looks like a Tax ID
            cert = c
            break
            
        if not cert:
            return jsonify({"error": "Certificate not found in Windows Store. Is the USB plugged in?"}), 400

        # 3. Create the Signature using Windows Crypto API
        # This will automatically produce the "CMS/PKCS7" format ETA wants!
        signer = win32crypt.CRYPT_SIGN_MESSAGE_PARA()
        signer.pSigningCert = cert
        signer.HashAlgorithm.pszObjId = win32crypt.szOID_RSA_SHA256RSA
        
        # This part does the heavy lifting
        cms_bytes = win32crypt.CryptSignMessage(signer, True, (data,))
        
        return jsonify({"signature_value": base64.b64encode(cms_bytes).decode('utf-8')})
        
    except Exception as e:
        print(f"Error: {e}")
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    print("Native Windows Signer Bridge is Running...")
    app.run(port=8080)
