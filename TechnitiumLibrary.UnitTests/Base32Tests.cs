using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace TechnitiumLibrary.UnitTests
{
    [TestClass]
    public class Base32Tests
    {
        // RFC 4648, section 10.
        [TestMethod]
        [DataRow("", "", "")]
        [DataRow("f", "MY======", "CO======")]
        [DataRow("fo", "MZXQ====", "CPNG====")]
        [DataRow("foo", "MZXW6===", "CPNMU===")]
        [DataRow("foob", "MZXW6YQ=", "CPNMUOG=")]
        [DataRow("fooba", "MZXW6YTB", "CPNMUOJ1")]
        [DataRow("foobar", "MZXW6YTBOI======", "CPNMUOJ1E8======")]
        public void Rfc4648Vectors(string input, string standard, string hex)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(input);

            Assert.AreEqual(standard, Base32.ToBase32String(bytes));
            Assert.AreEqual(hex, Base32.ToBase32HexString(bytes));
            Assert.AreEqual(standard.TrimEnd('='), Base32.ToBase32String(bytes, true));
            Assert.AreEqual(hex.TrimEnd('='), Base32.ToBase32HexString(bytes, true));

            CollectionAssert.AreEqual(bytes, Base32.FromBase32String(standard));
            CollectionAssert.AreEqual(bytes, Base32.FromBase32HexString(hex));
            CollectionAssert.AreEqual(bytes, Base32.FromBase32String(standard.TrimEnd('=')));
            CollectionAssert.AreEqual(bytes, Base32.FromBase32HexString(hex.TrimEnd('=')));
        }
    }
}
