program Holon.ChaCha.Bench;

{ Throughput benchmark. Builds with Delphi (XE2+) and FPC:
    fpc -O3 Holon.ChaCha.Bench.dpr
  Optional argument: kernel name to select (see the list printed first). }

{$IFDEF FPC}
  {$MODE DELPHI}
{$ENDIF}
{$APPTYPE CONSOLE}

uses
  SysUtils,
  Holon.ChaCha in '..\src\Holon.ChaCha.pas',
  Holon.Poly1305 in '..\src\Holon.Poly1305.pas',
  Holon.ChaCha.Cipher in '..\src\Holon.ChaCha.Cipher.pas',
  Holon.ChaCha.AEAD in '..\src\Holon.ChaCha.AEAD.pas',
  Holon.ChaCha.Random in '..\src\Holon.ChaCha.Random.pas';

const
  BUF_SIZE = 16 * 1024;
  MIN_SECONDS = 1.0;

var
  Buf: TBytes;
  Key, Nonce12, Nonce24: TBytes;

function Seconds: Double;
begin
  Result := Now * 86400.0;
end;

type
  TBenchProc = procedure;

procedure Bench(const Name: string; Proc: TBenchProc; BytesPerCall: Integer);
var
  Start, Elapsed: Double;
  Calls: Int64;
begin
  Proc; // warm up
  Calls := 0;
  Start := Seconds;
  repeat
    Proc;
    Inc(Calls);
    Elapsed := Seconds - Start;
  until Elapsed >= MIN_SECONDS;
  WriteLn(Format('%-32s %10.1f MB/s', [Name, Calls * BytesPerCall / Elapsed / 1e6]));
end;

var
  Cipher8, Cipher12, Cipher20: IChaChaCipher;
  AEAD: IChaChaAEAD;
  Rng: IChaChaRandom;
  PolyKey: TPoly1305Key;

procedure RunChaCha8;  begin Cipher8.Process(Buf[0], Buf[0], BUF_SIZE); end;
procedure RunChaCha12; begin Cipher12.Process(Buf[0], Buf[0], BUF_SIZE); end;
procedure RunChaCha20; begin Cipher20.Process(Buf[0], Buf[0], BUF_SIZE); end;
procedure RunPoly;     begin TPoly1305.Mac(PolyKey, Buf[0], BUF_SIZE); end;
procedure RunAEAD;
var
  T: TPoly1305Tag;
begin
  AEAD.EncryptDetached(@Nonce12[0], 12, nil, 0, @Buf[0], @Buf[0], BUF_SIZE, T);
end;
procedure RunRngBulk;  begin Rng.GetBytes(Buf[0], BUF_SIZE); end;
procedure RunRngSmall;
var
  i: Integer;
begin
  for i := 1 to 1024 do
    Rng.NextUInt32;
end;

procedure SeedFromCounter(var Buffer; Count: Integer);
begin
  // Benchmark only: the generator is reseeded rarely and quality is irrelevant here.
  FillChar(Buffer, Count, $42);
end;

var
  i: Integer;
  RngObj: TChaChaRandom;
begin
  for i := 0 to ChaChaKernelCount - 1 do
    WriteLn('kernel: ', ChaChaKernelAt(i).Name);
  if (ParamCount >= 1) and not ChaChaSelectKernel(ParamStr(1)) then
    WriteLn('unknown kernel ', ParamStr(1));
  WriteLn('active: ', ChaChaActiveKernelName);
  WriteLn;

  SetLength(Buf, BUF_SIZE);
  SetLength(Key, 32);
  SetLength(Nonce12, 12);
  SetLength(Nonce24, 24);
  FillChar(PolyKey, SizeOf(PolyKey), 1);
  Cipher8 := TChaChaCipher.Create(cvOriginal, Key, Copy(Nonce12, 0, 8), 0, crChaCha8);
  Cipher12 := TChaChaCipher.Create(cvOriginal, Key, Copy(Nonce12, 0, 8), 0, crChaCha12);
  Cipher20 := TChaChaCipher.Create(cvOriginal, Key, Copy(Nonce12, 0, 8), 0, crChaCha20);
  AEAD := TChaChaAEAD.Create(aeChaCha20Poly1305, Key);
  RngObj := TChaChaRandom.Create(SeedFromCounter);
  Rng := RngObj;

  Bench('ChaCha8  xor (16 KiB)', RunChaCha8, BUF_SIZE);
  Bench('ChaCha12 xor (16 KiB)', RunChaCha12, BUF_SIZE);
  Bench('ChaCha20 xor (16 KiB)', RunChaCha20, BUF_SIZE);
  Bench('Poly1305 (16 KiB)', RunPoly, BUF_SIZE);
  Bench('ChaCha20-Poly1305 seal (16 KiB)', RunAEAD, BUF_SIZE);
  Bench('Random GetBytes (16 KiB)', RunRngBulk, BUF_SIZE);
  Bench('Random NextUInt32 x1024', RunRngSmall, 4096);
  if RngObj.ForkProtection = fpWipeOnFork then
    WriteLn('  (fork protection: MADV_WIPEONFORK)')
  else
  begin
    WriteLn('  (fork protection: getpid per call)');
    RngObj.ForkDetection := False;
    Bench('  ... without fork detection', RunRngSmall, 4096);
  end;
end.
