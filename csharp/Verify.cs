using System;
using System.Security.Cryptography;
using System.Text;

public static class BeamWebhooks
{
    // rawBody is the request body exactly as received, before any JSON parsing.
    public static bool verifySignature(string secret, string id, string timestamp, byte[] rawBody, string header)
    {
        byte[] key = Convert.FromBase64String(secret.Substring("beam_whsec_".Length));
        if (key.Length == 0) return false;
        byte[] prefix = Encoding.UTF8.GetBytes($"{id}.{timestamp}.");
        byte[] message = new byte[prefix.Length + rawBody.Length];
        prefix.CopyTo(message, 0);
        rawBody.CopyTo(message, prefix.Length);
        byte[] expected = HMACSHA256.HashData(key, message);
        foreach (string part in header.Split(' '))
        {
            string[] pieces = part.Split(',', 2);
            if (pieces.Length != 2 || pieces[0] != "v1") continue;
            byte[] got;
            try { got = Convert.FromBase64String(pieces[1]); }
            catch (FormatException) { continue; }
            if (CryptographicOperations.FixedTimeEquals(got, expected)) return true;
        }
        return false;
    }

    // timestamp is the webhook-timestamp header and now is the current time, both in Unix seconds.
    public static bool isFresh(string timestamp, long now) =>
        long.TryParse(timestamp, out long sent) && Math.Abs(now - sent) <= 300;
}
