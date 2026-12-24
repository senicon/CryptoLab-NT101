using System.Numerics;

namespace CryptoLab.Core.Models;

public enum PlayfairMode { Matrix5x5, Matrix6x6 }
public enum CipherBlockMode { ECB, CBC, CTR }
public enum PaddingScheme { PKCS7, None }

public record TraceStep(string Title, string Detail);

public record PlayfairResult(
    char[,] KeyMatrix,
    IReadOnlyList<string> Digrams,
    string Output,
    IReadOnlyList<TraceStep> Steps);

public record RsaKeyPair(
    BigInteger P, BigInteger Q, BigInteger N, BigInteger Phi,
    BigInteger E, BigInteger D, IReadOnlyList<TraceStep> Steps);

/// <summary>Output holds decimal ciphertext, a decimal integer, or decoded UTF-8 text.</summary>
public record RsaResult(string Output, IReadOnlyList<TraceStep> Steps);

public record DesResult(byte[] Output, byte[]? IV, IReadOnlyList<TraceStep> Steps);
public record AesResult(byte[] Output, byte[]? IV, IReadOnlyList<TraceStep> Steps);
