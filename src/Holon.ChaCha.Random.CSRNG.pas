unit Holon.ChaCha.Random.CSRNG;

{ Seeds Holon.ChaCha.Random from Holon.CSRNG
  (https://github.com/jimmckeeth/DelphiCSPRNG), which wraps each platform's
  OS generator: BCryptGenRandom, getrandom(2) or /dev/urandom, and
  SecRandomCopyBytes.

  Adding this unit to a project is enough. Its initialization section makes
  CSRNGEntropy the DefaultEntropySource, unless the application has already
  assigned one, so TChaChaRandom.Create and ThreadRandom seed from the OS.

  Delphi only, because Holon.CSRNG uses Delphi 10.3+ language features. The
  rest of Holon.ChaCha needs only XE2 or FPC 3.2, and FPC users assign their
  own DefaultEntropySource. }

{$I Holon.ChaCha.inc}

interface

{ TChaChaEntropyProc backed by Holon.CSRNG. Raises ECSPRNGError if the OS
  generator fails, so a generator is never left unseeded. }
procedure CSRNGEntropy(var Buffer; Count: Integer);

implementation

uses
  System.SysUtils, Holon.CSRNG, Holon.CSRNG.Interfaces, Holon.ChaCha, Holon.ChaCha.Random;

procedure CSRNGEntropy(var Buffer; Count: Integer);
var
  Bytes: TBytes;
begin
  if Count <= 0 then
    Exit;
  Bytes := GetCSPRNGProvider.GetBytes(Count);
  try
    if Length(Bytes) <> Count then
      raise ECSPRNGError.CreateFmt('CSPRNG returned %d bytes, expected %d', [Length(Bytes), Count]);
    Move(Bytes[0], Buffer, Count);
  finally
    if Length(Bytes) > 0 then
      Wipe(Bytes[0], Length(Bytes));
  end;
end;

initialization
  if not Assigned(DefaultEntropySource) then
    DefaultEntropySource := CSRNGEntropy;

end.
