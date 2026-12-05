using System.Text.Json.Serialization;

namespace CryptographyHelper
{
	public class EncryptedPayload
	{
		[JsonPropertyName("k")]
		public required string Key { get; set; }
		[JsonPropertyName("i")]
		public required string Iv { get; set; }
		[JsonPropertyName("d")]
		public required string Data { get; set; }
	}
}
