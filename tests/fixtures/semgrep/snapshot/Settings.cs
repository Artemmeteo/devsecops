using System.Net;
using System.Net.Security;
using System.Security.Cryptography;

class Settings
{
    static void IgnoreErrors() {
        ServicePointManager.ServerCertificateValidationCallback += (s, c, chain, errors) => true;
    }

    static void CheckErrors() {
        ServicePointManager.ServerCertificateValidationCallback += (s, c, chain, errors) => errors == SslPolicyErrors.None;
    }

    static SymmetricAlgorithm Legacy() {
        return DES.Create();
    }

    static SymmetricAlgorithm Modern() {
        return Aes.Create();
    }
}
