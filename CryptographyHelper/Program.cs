using System.Net;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;

namespace CryptographyHelper
{
	public class Program
	{
		static RSA Rsa
		{
			get
			{
				field ??= RSA.Create(2048);
				return field;
			}
			set;
		}

		static Dictionary<string, string> _knownKeys = [];

		static void Main() {
			Directory.CreateDirectory("keys");
			LoadOrCreateKeys();
			LoadKnownKeys();
			var listener = new HttpListener();
			listener.Prefixes.Add("http://127.0.0.1:3000/");
			listener.Start();
			Console.WriteLine("Server running on http://127.0.0.1:3000/");
			while (true)
			{
				var ctx = listener.GetContext();
				HandleRequest(ctx);
			}
			// ReSharper disable once FunctionNeverReturns
		}

		static void HandleRequest(HttpListenerContext ctx)
		{
			try {
				var path = ctx.Request.Url?.AbsolutePath;
				switch (path)
				{
					case "/get-public-key":
					{
						Respond(ctx, File.ReadAllText("keys/public.pem"));
						break;
					}
					case "/add-public-key":
					{
						var body = ReadBody(ctx);
						var data = JsonSerializer.Deserialize<Dictionary<string, string>>(body);
						var key = data?["key"];
						if (key is not null && !key.StartsWith("-----BEGIN"))
							key = $"-----BEGIN PUBLIC KEY-----\n{key}-----END PUBLIC KEY-----";
						if (data?["user"] is not null && key is not null) _knownKeys[data["user"]] = key;
						SaveKnownKeys();
						Respond(ctx, "OK");
						break;
					}
					case "/encrypt":
					{
						var body = ReadBody(ctx);
						var data = JsonSerializer.Deserialize<Dictionary<string, string>>(body);
						var user = data?["user"];
						var message = data?["message"];
						if (user is null || !_knownKeys.ContainsKey(user))
						{
							Respond(ctx, "Unknown user", 400);
							break;
						}
						if (message is null)
						{
							Respond(ctx, "Unknown message", 400);
							break;
						}
						var encrypted = Encrypt(message, _knownKeys[user]);
						Respond(ctx, JsonSerializer.Serialize(encrypted));
						break;
					}
					case "/decrypt":
					{
						var body = ReadBody(ctx);
						var encrypted = JsonSerializer.Deserialize<EncryptedPayload>(body);
						if (encrypted is null)
						{
							Respond(ctx, "Unknown encrypted message", 400);
							break;
						}
						var result = Decrypt(encrypted);
						Respond(ctx, result);
						break;
					}
					default:
					{
						Respond(ctx, "Not found", 404);
						break;
					}
				}
			}
			catch (Exception ex)
			{
				Respond(ctx, ex.ToString(), 500);
			}
		}

		static EncryptedPayload Encrypt(string message, string publicKeyPem)
		{
			using var aes = Aes.Create();
			aes.GenerateKey();
			aes.GenerateIV();
			byte[] encryptedData;
			using (var encryptor = aes.CreateEncryptor())
			{
				var bytes = Encoding.UTF8.GetBytes(message);
				encryptedData = encryptor.TransformFinalBlock(bytes, 0, bytes.Length);
			}
			using var rsaPub = RSA.Create();
			rsaPub.ImportFromPem(publicKeyPem);
			var encryptedKey = rsaPub.Encrypt(aes.Key, RSAEncryptionPadding.OaepSHA256);
			return new EncryptedPayload
			{
				Key = Convert.ToBase64String(encryptedKey),
				Iv = Convert.ToBase64String(aes.IV),
				Data = Convert.ToBase64String(encryptedData)
			};
		}

		static string Decrypt(EncryptedPayload payload)
		{
			var aesKey = Rsa.Decrypt(Convert.FromBase64String(payload.Key), RSAEncryptionPadding.OaepSHA256);
			using var aes = Aes.Create();
			aes.Key = aesKey;
			aes.IV = Convert.FromBase64String(payload.Iv);
			using var decryptor = aes.CreateDecryptor();
			var decrypted = decryptor.TransformFinalBlock(Convert.FromBase64String(payload.Data), 0, Convert.FromBase64String(payload.Data).Length);
			return Encoding.UTF8.GetString(decrypted);
		}

		static void LoadOrCreateKeys()
		{
			if (File.Exists("keys/private.pem"))
			{
				Rsa = RSA.Create();
				Rsa.ImportFromPem(File.ReadAllText("keys/private.pem"));
			}
			else
			{
				Rsa = RSA.Create(2048);
				File.WriteAllText("keys/private.pem", ExportPrivateKeyPem(Rsa));
				File.WriteAllText("keys/public.pem", ExportPublicKeyPem(Rsa));
			}
		}

		static void LoadKnownKeys()
		{
			if (File.Exists("keys/known_keys.json"))
			{
				_knownKeys = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText("keys/known_keys.json")) ?? [];
			}
		}

		static void SaveKnownKeys()
		{
			File.WriteAllText("keys/known_keys.json", JsonSerializer.Serialize(_knownKeys));
		}

		static string ExportPublicKeyPem(RSA rsa)
		{
			return new string(PemEncoding.Write("PUBLIC KEY", rsa.ExportSubjectPublicKeyInfo()));
		}

		static string ExportPrivateKeyPem(RSA rsa)
		{
			return new string(PemEncoding.Write("PRIVATE KEY", rsa.ExportPkcs8PrivateKey()));
		}

		static string ReadBody(HttpListenerContext ctx)
		{
			using var reader = new StreamReader(ctx.Request.InputStream);
			return reader.ReadToEnd();
		}

		static void Respond(HttpListenerContext ctx, string text, int status = 200)
		{
			var buffer = Encoding.UTF8.GetBytes(text);
			ctx.Response.StatusCode = status;
			ctx.Response.OutputStream.Write(buffer, 0, buffer.Length);
			ctx.Response.Close();
		}
	}
}
