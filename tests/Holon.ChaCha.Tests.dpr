program Holon.ChaCha.Tests;

{ ChaChaPascal test runner. Builds with Delphi (XE2+) and FPC:
    fpc -O3 Holon.ChaCha.Tests.dpr
  Run:  Holon.ChaCha.Tests [vector-directory]
  The exit code is the number of failed checks (capped at 255). }

{$IFDEF FPC}
  {$MODE DELPHI}
{$ENDIF}
{$APPTYPE CONSOLE}
{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}
{$POINTERMATH ON}

uses
  {$IFDEF FPC}
  {$IFDEF UNIX}
  cthreads,
  {$ENDIF }
  {$ENDIF }
  SysUtils,
  Classes,
  Holon.ChaCha,
  Holon.ChaCha.Random,
  Holon.ChaCha.Cipher,
  Holon.ChaCha.AEAD,
  Holon.Poly1305;

var
  Passed, Failed: Integer;
  VectorDir: string;
  TestSeed: Cardinal = 2463534242;

{ ---------------------------------------------------------------- helpers }

procedure Check(Cond: Boolean; const Msg: string);
begin
  if Cond then
    Inc(Passed)
  else
  begin
    Inc(Failed);
    if Failed <= 50 then
      WriteLn('  FAIL: ', Msg);
  end;
end;

function TestRand: Cardinal;
begin
  // xorshift32: deterministic chunking/offsets for reproducible failures
  TestSeed := TestSeed xor (TestSeed shl 13);
  TestSeed := TestSeed xor (TestSeed shr 17);
  TestSeed := TestSeed xor (TestSeed shl 5);
  Result := TestSeed;
end;

function HexToBytes(const S: string): TBytes;
var
  i: Integer;
begin
  SetLength(Result, Length(S) div 2);
  for i := 0 to High(Result) do
    Result[i] := StrToInt('$' + Copy(S, 2 * i + 1, 2));
end;

function BytesToHex(const B: TBytes): string;
const
  Digits: array[0..15] of Char = '0123456789abcdef';
var
  i: Integer;
begin
  SetLength(Result, Length(B) * 2);
  for i := 0 to High(B) do
  begin
    Result[2 * i + 1] := Digits[B[i] shr 4];
    Result[2 * i + 2] := Digits[B[i] and 15];
  end;
end;

function SameBytes(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and
    ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

function Ptr(const B: TBytes): PByte;
begin
  if Length(B) > 0 then
    Result := @B[0]
  else
    Result := nil;
end;

function Slice(const B: TBytes; Start, Count: Integer): TBytes;
begin
  SetLength(Result, Count);
  if Count > 0 then
    Move(B[Start], Result[0], Count);
end;

function ParseUInt64(const S: string): UInt64;
var
  i: Integer;
begin
  Result := 0;
  for i := 1 to Length(S) do
    Result := Result * 10 + UInt64(Ord(S[i]) - Ord('0'));
end;

function CopyBytes(const B: TBytes): TBytes;
begin
  Result := Slice(B, 0, Length(B));
end;

function ParseVariant(const S: string): TChaChaVariant;
begin
  if S = 'original' then
    Result := cvOriginal
  else if S = 'ietf' then
    Result := cvIETF
  else
    Result := cvXChaCha;
end;

function ParseRounds(const S: string): TChaChaRounds;
begin
  if S = '8' then
    Result := crChaCha8
  else if S = '12' then
    Result := crChaCha12
  else
    Result := crChaCha20;
end;

{ ----------------------------------------------------------- vector files }

type
  TRecordHandler = procedure(Rec: TStrings);

procedure ForEachRecord(const FileName, Kind: string; Handler: TRecordHandler);
var
  Lines, Rec: TStringList;
  i, p: Integer;
  Line, CurKind: string;

  procedure Flush;
  begin
    if (CurKind = Kind) and (Rec.Count > 0) then
      Handler(Rec);
    Rec.Clear;
  end;

begin
  Lines := TStringList.Create;
  Rec := TStringList.Create;
  try
    Lines.LoadFromFile(IncludeTrailingPathDelimiter(VectorDir) + FileName);
    CurKind := '';
    for i := 0 to Lines.Count - 1 do
    begin
      Line := Trim(Lines[i]);
      if (Line = '') or (Line[1] = '#') then
        Continue;
      if Line[1] = '[' then
      begin
        Flush;
        CurKind := Copy(Line, 2, Length(Line) - 2);
        Continue;
      end;
      p := Pos('=', Line);
      if p > 0 then
        Rec.Values[Trim(Copy(Line, 1, p - 1))] := Trim(Copy(Line, p + 1, MaxInt));
    end;
    Flush;
  finally
    Rec.Free;
    Lines.Free;
  end;
end;

function Field(Rec: TStrings; const Name: string): string;
begin
  // TStrings.Values cannot distinguish "missing" from "empty"; vectors use
  // empty values for zero-length data, which is what we want anyway.
  Result := Rec.Values[Name];
end;

{ ------------------------------------------------------------ stream tests }

procedure CheckStream(Rec: TStrings);
var
  Name: string;
  V: TChaChaVariant;
  R: TChaChaRounds;
  Key, Nonce, Input, Expected, Got, Buf: TBytes;
  Counter: UInt64;
  C: IChaChaCipher;
  k, Pos, Chunk, Len, Off: Integer;
  OldKernel: string;
begin
  Name := Field(Rec, 'name');
  V := ParseVariant(Field(Rec, 'variant'));
  R := ParseRounds(Field(Rec, 'rounds'));
  Key := HexToBytes(Field(Rec, 'key'));
  Nonce := HexToBytes(Field(Rec, 'nonce'));
  Counter := ParseUInt64(Field(Rec, 'counter'));
  Input := HexToBytes(Field(Rec, 'input'));
  Expected := HexToBytes(Field(Rec, 'output'));
  Len := Length(Input);

  OldKernel := ChaChaActiveKernelName;
  for k := 0 to ChaChaKernelCount - 1 do
  begin
    ChaChaSelectKernel(ChaChaKernelAt(k).Name);
    Name := Field(Rec, 'name') + ' [' + ChaChaKernelAt(k).Name + ']';

    // one shot
    C := TChaChaCipher.Create(V, Key, Nonce, Counter, R);
    Got := C.Process(Input);
    Check(SameBytes(Got, Expected), Name + ': one-shot');

    // keystream xor input
    C := TChaChaCipher.Create(V, Key, Nonce, Counter, R);
    Got := C.Keystream(Len);
    for Pos := 0 to Len - 1 do
      Got[Pos] := Got[Pos] xor Input[Pos];
    Check(SameBytes(Got, Expected), Name + ': keystream');

    // random chunking
    C := TChaChaCipher.Create(V, Key, Nonce, Counter, R);
    SetLength(Got, Len);
    Pos := 0;
    while Pos < Len do
    begin
      Chunk := Integer(TestRand mod 150);
      if Chunk > Len - Pos then
        Chunk := Len - Pos;
      if Chunk > 0 then
        C.Process(Input[Pos], Got[Pos], Chunk);
      Inc(Pos, Chunk);
    end;
    Check(SameBytes(Got, Expected), Name + ': chunked');
    Check(C.Position = Counter * 64 + UInt64(Len), Name + ': position after chunked');

    // in place, unaligned
    Off := 1 + Integer(TestRand mod 3);
    SetLength(Buf, Len + Off);
    if Len > 0 then
      Move(Input[0], Buf[Off], Len);
    C := TChaChaCipher.Create(V, Key, Nonce, Counter, R);
    if Len > 0 then
      C.Process(Buf[Off], Buf[Off], Len);
    Check(SameBytes(Slice(Buf, Off, Len), Expected), Name + ': in-place unaligned');

    // seek
    if Len > 0 then
    begin
      Pos := Integer(TestRand mod Cardinal(Len));
      C := TChaChaCipher.Create(V, Key, Nonce, 0, R);
      C.Seek(Counter + UInt64(Pos div 64), Pos mod 64);
      Check(C.Position = Counter * 64 + UInt64(Pos), Name + ': position after seek');
      Check(C.BlockCounter = Counter + UInt64(Pos div 64), Name + ': block counter after seek');
      Got := C.Process(Slice(Input, Pos, Len - Pos));
      Check(SameBytes(Got, Slice(Expected, Pos, Len - Pos)), Name + ': seek');
      if Counter < UInt64(1) shl 50 then
      begin
        C.Position := Counter * 64 + UInt64(Pos);
        Got := C.Process(Slice(Input, Pos, Len - Pos));
        Check(SameBytes(Got, Slice(Expected, Pos, Len - Pos)), Name + ': position seek');
      end;
    end;
  end;
  ChaChaSelectKernel(OldKernel);
end;

procedure CheckHChaCha(Rec: TStrings);
var
  Key, Nonce, Expected, Got: TBytes;
begin
  Key := HexToBytes(Field(Rec, 'key'));
  Nonce := HexToBytes(Field(Rec, 'nonce'));
  Expected := HexToBytes(Field(Rec, 'output'));
  SetLength(Got, 32);
  HChaCha(@Key[0], @Nonce[0], ChaChaDoubleRounds(ParseRounds(Field(Rec, 'rounds'))), @Got[0]);
  Check(SameBytes(Got, Expected), Field(Rec, 'name'));
end;

{ ---------------------------------------------------------- poly1305 tests }

procedure CheckPoly(Rec: TStrings);
var
  Name: string;
  Key, Msg, Expected, Got: TBytes;
  P: IPoly1305;
  Pos, Chunk: Integer;
  K: TPoly1305Key;
  T: TPoly1305Tag;
begin
  Name := Field(Rec, 'name');
  Key := HexToBytes(Field(Rec, 'key'));
  Msg := HexToBytes(Field(Rec, 'msg'));
  Expected := HexToBytes(Field(Rec, 'tag'));

  Got := TPoly1305.Mac(Key, Msg);
  Check(SameBytes(Got, Expected), 'Poly1305 ' + Name + ': one-shot');

  P := TPoly1305.Create(Key);
  Pos := 0;
  while Pos < Length(Msg) do
  begin
    Chunk := Integer(TestRand mod 40);
    if Chunk > Length(Msg) - Pos then
      Chunk := Length(Msg) - Pos;
    if Chunk > 0 then
      P.Update(Msg[Pos], Chunk);
    Inc(Pos, Chunk);
  end;
  Check(SameBytes(P.FinalBytes, Expected), 'Poly1305 ' + Name + ': chunked');

  Move(Key[0], K[0], 32);
  T := TPoly1305.Mac(K, Ptr(Msg)^, Length(Msg));
  Check(CompareMem(@T[0], @Expected[0], 16), 'Poly1305 ' + Name + ': record API');
end;

{ -------------------------------------------------------------- AEAD tests }

procedure CheckAEAD(Rec: TStrings);
var
  Name: string;
  V: TAEADVariant;
  R: TChaChaRounds;
  Key, Nonce, AAD, Msg, CT, Tag, Sealed, Opened, Tampered, Dst: TBytes;
  Valid, Ok, Raised: Boolean;
  A: IChaChaAEAD;
  T: TPoly1305Tag;
  i: Integer;
begin
  Name := 'AEAD ' + Field(Rec, 'name');
  if Field(Rec, 'variant') = 'ietf' then
    V := aeChaCha20Poly1305
  else
    V := aeXChaCha20Poly1305;
  R := crChaCha20;
  if Field(Rec, 'rounds') <> '' then
    R := ParseRounds(Field(Rec, 'rounds'));
  Key := HexToBytes(Field(Rec, 'key'));
  Nonce := HexToBytes(Field(Rec, 'nonce'));
  AAD := HexToBytes(Field(Rec, 'aad'));
  Msg := HexToBytes(Field(Rec, 'msg'));
  CT := HexToBytes(Field(Rec, 'ct'));
  Tag := HexToBytes(Field(Rec, 'tag'));
  Valid := Field(Rec, 'valid') = '1';

  A := TChaChaAEAD.Create(V, Key, R);
  SetLength(Sealed, Length(CT) + Length(Tag));
  if Length(CT) > 0 then
    Move(CT[0], Sealed[0], Length(CT));
  if Length(Tag) > 0 then
    Move(Tag[0], Sealed[Length(CT)], Length(Tag));

  if Length(Nonce) <> A.NonceSize then
  begin
    // Wycheproof "invalid parameter" cases: must be rejected loudly.
    Raised := False;
    try
      A.Seal(Nonce, Msg, AAD);
    except
      on EChaChaError do
        Raised := True;
    end;
    Check(Raised and not Valid, Name + ': bad nonce length rejected');
    Exit;
  end;

  if Valid then
  begin
    Check(SameBytes(A.Seal(Nonce, Msg, AAD), Sealed), Name + ': seal');
    Ok := A.Open(Nonce, Sealed, AAD, Opened);
    Check(Ok and SameBytes(Opened, Msg), Name + ': open');

    // detached, in place
    Dst := CopyBytes(Msg);
    A.EncryptDetached(Ptr(Nonce), Length(Nonce), Ptr(AAD), Length(AAD), Ptr(Dst), Ptr(Dst),
      Length(Dst), T);
    Check(SameBytes(Dst, CT) and CompareMem(@T[0], @Tag[0], 16), Name + ': detached in-place');

    // tampering anywhere must fail and must not write plaintext
    Tampered := CopyBytes(Sealed);
    i := Integer(TestRand mod Cardinal(Length(Tampered)));
    Tampered[i] := Tampered[i] xor (1 shl (TestRand mod 8));
    Check(not A.Open(Nonce, Tampered, AAD, Opened) and (Opened = nil), Name + ': tampered ciphertext/tag');
    if Length(AAD) > 0 then
    begin
      Tampered := CopyBytes(AAD);
      Tampered[0] := Tampered[0] xor 1;
      Check(not A.Open(Nonce, Sealed, Tampered, Opened), Name + ': tampered AAD');
    end;
    Tampered := CopyBytes(Nonce);
    Tampered[High(Tampered)] := Tampered[High(Tampered)] xor $80;
    Check(not A.Open(Tampered, Sealed, AAD, Opened), Name + ': wrong nonce');
    if Length(CT) > 0 then
    begin
      SetLength(Dst, Length(CT));
      FillChar(Dst[0], Length(Dst), $5A);
      Move(Tag[0], T[0], 16);
      T[0] := T[0] xor 1;
      Ok := A.DecryptDetached(Ptr(Nonce), Length(Nonce), Ptr(AAD), Length(AAD), Ptr(CT), Ptr(Dst),
        Length(CT), T);
      Check(not Ok and (Dst[0] = $5A) and (Dst[High(Dst)] = $5A), Name + ': output untouched on failure');
    end;
  end
  else
  begin
    Ok := A.Open(Nonce, Sealed, AAD, Opened);
    Check(not Ok and (Opened = nil), Name + ': invalid vector rejected');
  end;
end;

{ ------------------------------------------------------------ RNG vectors }

procedure CheckRandomVector(Rec: TStrings);
var
  Seed: TChaChaSeed;
  SeedBytes, Expected, Got, Part, Ent: TBytes;
  Requests: TStringList;
  G: IChaChaRandom;
  i, n: Integer;
  Item: string;
begin
  SeedBytes := HexToBytes(Field(Rec, 'seed'));
  Move(SeedBytes[0], Seed[0], 32);
  Expected := HexToBytes(Field(Rec, 'output'));
  G := TChaChaRandom.CreateDeterministic(Seed, ParseRounds(Field(Rec, 'rounds')));
  Requests := TStringList.Create;
  try
    Requests.Delimiter := ',';
    Requests.StrictDelimiter := True;
    Requests.DelimitedText := Field(Rec, 'requests');
    Got := nil;
    for i := 0 to Requests.Count - 1 do
    begin
      Item := Requests[i];
      if Item[1] = '+' then
      begin
        Ent := HexToBytes(Copy(Item, 2, MaxInt));
        G.AddEntropy(Ent[0], Length(Ent));
        Continue;
      end;
      n := StrToInt(Item);
      Part := G.GetBytes(n);
      SetLength(Got, Length(Got) + n);
      Move(Part[0], Got[Length(Got) - n], n);
    end;
  finally
    Requests.Free;
  end;
  Check(SameBytes(Got, Expected), 'Random ' + Field(Rec, 'name'));
end;

{ ------------------------------------------------------- property tests }

type
  TSimpleProc = procedure;

function ExpectRaise(Proc: TSimpleProc): Boolean;
begin
  Result := False;
  try
    Proc;
  except
    on EChaChaError do
      Result := True;
  end;
end;

procedure BadKey;
begin
  TChaChaCipher.Create(cvIETF, HexToBytes('00112233445566778899aabbccddeeff'), HexToBytes('000000000000000000000000')).Free;
end;

procedure BadNonce;
var
  K: TBytes;
begin
  SetLength(K, 32);
  TChaChaCipher.Create(cvXChaCha, K, HexToBytes('000000000000000000000000')).Free;
end;

procedure BadCounter;
var
  K, N: TBytes;
begin
  SetLength(K, 32);
  SetLength(N, 12);
  TChaChaCipher.Create(cvIETF, K, N, UInt64(1) shl 32).Free;
end;

procedure BadAEADKey;
var
  K: TBytes;
begin
  SetLength(K, 31);
  TChaChaAEAD.Create(aeChaCha20Poly1305, K).Free;
end;

procedure NoEntropy;
begin
  TChaChaRandom.Create.Free;
end;

procedure TestErrors;
begin
  WriteLn('Parameter validation');
  Check(ExpectRaise(BadKey), '16-byte key rejected for IETF');
  Check(ExpectRaise(BadNonce), 'wrong nonce length rejected');
  Check(ExpectRaise(BadCounter), 'IETF counter >= 2^32 rejected');
  Check(ExpectRaise(BadAEADKey), 'short AEAD key rejected');
  Check(ExpectRaise(NoEntropy), 'RNG without entropy source rejected');
end;

procedure TestIETFLimit;
var
  K, N, Buf, Before: TBytes;
  C: IChaChaCipher;
  Raised: Boolean;
begin
  WriteLn('IETF counter limit');
  SetLength(K, 32);
  SetLength(N, 12);
  SetLength(Buf, 130);
  C := TChaChaCipher.Create(cvIETF, K, N, $FFFFFFFF);
  Before := CopyBytes(Buf);
  Raised := False;
  try
    C.Process(Buf[0], Buf[0], 65);
  except
    on EChaChaCounterOverflow do
      Raised := True;
  end;
  Check(Raised, 'overflowing request raises');
  Check(SameBytes(Buf, Before) and (C.Position = UInt64($FFFFFFFF) * 64),
    'failed request leaves buffer and position untouched');
  C.Process(Buf[0], Buf[0], 64);
  Check(C.Position = UInt64(1) shl 38, 'last block usable');
  Raised := False;
  try
    C.Process(Buf[0], Buf[0], 1);
  except
    on EChaChaCounterOverflow do
      Raised := True;
  end;
  Check(Raised, 'nothing after the last block');
end;

procedure TestBurn;
var
  K, N: TBytes;
  C: IChaChaCipher;
  Raised: Boolean;
begin
  WriteLn('Burn');
  SetLength(K, 32);
  SetLength(N, 8);
  C := TChaChaCipher.Create(cvOriginal, K, N);
  C.Burn;
  Raised := False;
  try
    C.Keystream(16);
  except
    on EChaChaError do
      Raised := True;
  end;
  Check(Raised, 'burned cipher refuses to run');
end;

procedure TestKernelsAgree;
var
  k, Trial, Blocks, i: Integer;
  St, St0, StRef: TChaChaState;
  Src, A, B: TBytes;
  W: TChaChaState;
  R: TChaChaRounds;
  DR: Integer;
begin
  WriteLn('Kernel cross-check (', ChaChaKernelCount, ' kernel(s))');
  for Trial := 1 to 200 do
  begin
    for i := 0 to 15 do
      St0[i] := TestRand;
    // keep some trials right below a 32-bit counter carry
    if Trial mod 4 = 0 then
      St0[12] := $FFFFFFFF - (TestRand mod 8);
    R := TChaChaRounds(TestRand mod 3);
    DR := ChaChaDoubleRounds(R);
    Blocks := 1 + Integer(TestRand mod 40);
    SetLength(Src, Blocks * 64);
    for i := 0 to High(Src) do
      Src[i] := Byte(TestRand);

    // reference: the raw block function, one block at a time
    SetLength(A, Blocks * 64);
    StRef := St0;
    for i := 0 to Blocks - 1 do
    begin
      ChaChaBlockWords(StRef, W, DR);
      Move(W[0], A[i * 64], 64);  // little-endian hosts only; checked below
      StRef[12] := StRef[12] + 1;
      if StRef[12] = 0 then
        StRef[13] := StRef[13] + 1;
    end;
{$IFDEF ENDIAN_BIG}
    for i := 0 to Blocks * 16 - 1 do
      StoreLE32(@A[i * 4], PCardinal(@A[i * 4])^);
{$ENDIF}

    for k := 0 to ChaChaKernelCount - 1 do
    begin
      SetLength(B, Blocks * 64);
      St := St0;
      ChaChaKernelAt(k).Blocks(St, DR, nil, @B[0], Blocks);
      Check(SameBytes(A, B) and (St[12] = StRef[12]) and (St[13] = StRef[13]),
        ChaChaKernelAt(k).Name + ': keystream');
      St := St0;
      ChaChaKernelAt(k).Blocks(St, DR, @Src[0], @B[0], Blocks);
      for i := 0 to High(B) do
        B[i] := B[i] xor Src[i];
      Check(SameBytes(A, B), ChaChaKernelAt(k).Name + ': xor');
    end;
  end;
end;

{ ---------------------------------------------------------- RNG behaviour }

var
  EntropyCounter: Cardinal = 0;

procedure TestEntropy(var Buffer; Count: Integer);
{$IFDEF UNIX}
var
  F: TFileStream;
begin
  F := TFileStream.Create('/dev/urandom', fmOpenRead or fmShareDenyNone);
  try
    F.ReadBuffer(Buffer, Count);
  finally
    F.Free;
  end;
{$ELSE}
var
  P: PByte;
  i: Integer;
begin
  // Test-only fallback: distinct but NOT secret. Production code must use a
  // real OS source (BCryptGenRandom, SecRandomCopyBytes, getrandom, ...).
  P := @Buffer;
  Inc(EntropyCounter);
  for i := 0 to Count - 1 do
    P[i] := Byte((EntropyCounter * 2654435761) shr (i mod 24)) xor Byte(Trunc(Now * 86400000));
{$ENDIF}
end;

procedure TestRandomBehaviour;
var
  G: IChaChaRandom;
  Seed: TChaChaSeed;
  Counts: array[0..9] of Integer;
  i, v, MinSeen, MaxSeen: Integer;
  D: Double;
  A, B: TBytes;
  Ok: Boolean;
begin
  WriteLn('Random generator behaviour');
  FillChar(Seed, SizeOf(Seed), 7);
  G := TChaChaRandom.CreateDeterministic(Seed);

  FillChar(Counts, SizeOf(Counts), 0);
  for i := 1 to 100000 do
    Inc(Counts[G.NextBelow(10)]);
  Ok := True;
  for i := 0 to 9 do
    if Abs(Counts[i] - 10000) > 600 then
      Ok := False;
  Check(Ok, 'NextBelow(10) roughly uniform');
  Check(G.NextBelow(0) = 0, 'NextBelow(0) = 0');
  Check(G.NextBelow(1) = 0, 'NextBelow(1) = 0');

  Ok := True;
  for i := 1 to 10000 do
  begin
    D := G.NextDouble;
    if (D < 0) or (D >= 1) then
      Ok := False;
  end;
  Check(Ok, 'NextDouble in [0,1)');

  MinSeen := MaxInt;
  MaxSeen := -MaxInt;
  for i := 1 to 2000 do
  begin
    v := G.NextRange(-3, 3);
    if v < MinSeen then MinSeen := v;
    if v > MaxSeen then MaxSeen := v;
  end;
  Check((MinSeen = -3) and (MaxSeen = 3), 'NextRange inclusive bounds');
  G.NextRange(Low(Integer), High(Integer));
  Check(G.NextRange(5, 5) = 5, 'NextRange single value');
  Check(Length(G.GetBytes(0)) = 0, 'GetBytes(0)');

  // Entropy-seeded instances must differ from each other
  G := TChaChaRandom.Create(TestEntropy);
  A := G.GetBytes(64);
  G := TChaChaRandom.Create(TestEntropy);
  B := G.GetBytes(64);
  Check(not SameBytes(A, B), 'independent seeded instances differ');

  // Default source plumbing and Reseed
  DefaultEntropySource := TestEntropy;
  G := TChaChaRandom.Create;
  A := G.GetBytes(32);
  G.Reseed;
  B := G.GetBytes(32);
  Check(not SameBytes(A, B), 'output continues after reseed');
  // Large requests (direct generation) are not repeated
  A := G.GetBytes(100000);
  B := G.GetBytes(100000);
  Check(not SameBytes(A, B), 'large requests differ');
end;

type
  TRandomThread = class(TThread)
  public
    Output: TBytes;
    procedure Execute; override;
  end;

procedure TRandomThread.Execute;
begin
  try
    Output := ThreadRandom.GetBytes(32);
    // the same thread keeps the same generator: next bytes must differ
    if SameBytes(Output, ThreadRandom.GetBytes(32)) then
      Output := nil;
  finally
    ReleaseThreadRandom;
  end;
end;

procedure TestThreads;
const
  N = 8;
var
  T: array[0..N - 1] of TRandomThread;
  i, j: Integer;
  Ok: Boolean;
begin
  WriteLn('Per-thread generators');
  DefaultEntropySource := TestEntropy;
  for i := 0 to N - 1 do
    T[i] := TRandomThread.Create(False);
  for i := 0 to N - 1 do
    T[i].WaitFor;
  Ok := True;
  for i := 0 to N - 1 do
  begin
    if Length(T[i].Output) <> 32 then
      Ok := False;
    for j := 0 to i - 1 do
      if SameBytes(T[i].Output, T[j].Output) then
        Ok := False;
  end;
  Check(Ok, 'threads get distinct, working generators');
  for i := 0 to N - 1 do
    T[i].Free;
  Check(ThreadRandom.GetBytes(16) <> nil, 'main-thread generator');
end;

{$IFDEF FPC}
{$IFDEF UNIX}
type
  TBlock32 = array[0..31] of Byte;
  TChildAction = (caGetBytes, caAddEntropyThenGetBytes);

{ Forks; the child performs Action on G and sends back 32 output bytes. }
function ChildOutput(const G: IChaChaRandom; Action: TChildAction): TBlock32;
const
  Fixed: array[0..7] of Byte = (1, 2, 3, 4, 5, 6, 7, 8);
var
  Fds: TFilDes;
  Pid: TPid;
  Status: cint;
  Buf: TBlock32;
begin
  FillChar(Result, SizeOf(Result), 0);
  if FpPipe(Fds) <> 0 then
    Exit;
  Pid := FpFork;
  if Pid = 0 then
  begin
    if Action = caAddEntropyThenGetBytes then
      G.AddEntropy(Fixed, SizeOf(Fixed));
    G.GetBytes(Buf, SizeOf(Buf));
    FpWrite(Fds[1], Buf, SizeOf(Buf));
    FpExit(0);
  end;
  FpRead(Fds[0], Result, SizeOf(Result));
  FpWaitPid(Pid, @Status, 0);
  FpClose(Fds[0]);
  FpClose(Fds[1]);
end;

procedure TestFork;
var
  Obj: TChaChaRandom;
  G: IChaChaRandom;
  Parent, Child, Child2: TBlock32;
  Seed: TChaChaSeed;
begin
  WriteLn('Fork protection');
  Obj := TChaChaRandom.Create(TestEntropy);
  G := Obj;
{$IF defined(LINUX) and not defined(HOLON_CHACHA_NO_WIPEONFORK)}
  Check(Obj.ForkProtection = fpWipeOnFork, 'Linux uses MADV_WIPEONFORK');
{$ELSE}
  Check(Obj.ForkProtection = fpProcessId, 'getpid fallback in use');
{$IFEND}

  G.GetBytes(Parent, 8); // leave buffered bytes behind that a child could repeat
  Child := ChildOutput(G, caGetBytes);
  Child2 := ChildOutput(G, caGetBytes);
  G.GetBytes(Parent, 32);
  Check(not CompareMem(@Parent[0], @Child[0], 32), 'child does not repeat the parent');
  Check(not CompareMem(@Child[0], @Child2[0], 32), 'children do not repeat each other');

  // Mixing caller data into a wiped (all-zero) key must not make the
  // child's output a function of that data alone.
  Child := ChildOutput(G, caAddEntropyThenGetBytes);
  Child2 := ChildOutput(G, caAddEntropyThenGetBytes);
  Check(not CompareMem(@Child[0], @Child2[0], 32), 'AddEntropy in a child is not predictable');

  if Obj.ForkProtection = fpWipeOnFork then
  begin
    // Wipe-on-fork protects even with the getpid check switched off.
    Obj.ForkDetection := False;
    Child := ChildOutput(G, caGetBytes);
    G.GetBytes(Parent, 32);
    Check(not CompareMem(@Parent[0], @Child[0], 32), 'wipe-on-fork works without getpid');
  end;

  // Deterministic generators deliberately continue the parent's stream.
  FillChar(Seed, SizeOf(Seed), 9);
  G := TChaChaRandom.CreateDeterministic(Seed);
  G.GetBytes(Parent, 8);
  Child := ChildOutput(G, caGetBytes);
  G.GetBytes(Parent, 32);
  Check(CompareMem(@Parent[0], @Child[0], 32), 'deterministic generator ignores fork');
end;
{$ENDIF}
{$ENDIF}

{ ---------------------------------------------------------------- main }

procedure Section(const Title, FileName, Kind: string; Handler: TRecordHandler);
var
  Before: Integer;
begin
  Before := Passed + Failed;
  ForEachRecord(FileName, Kind, Handler);
  WriteLn(Format('%-44s %6d checks', [Title, Passed + Failed - Before]));
end;

function DefaultVectorDir: string;
var
  ExePath, Candidate: string;
begin
  ExePath := ExtractFilePath(ParamStr(0));
  // FPC build: exe sits in tests/, vectors/ is right next to it.
  Candidate := ExePath + 'vectors';
  if DirectoryExists(Candidate) then
    Exit(Candidate);
  // Delphi build: exe sits in bin\<Platform>\<Config>, vectors/ is under tests\.
  Candidate := ExePath + '..\..\..\tests\vectors';
  if DirectoryExists(Candidate) then
    Exit(Candidate);
  Result := ExePath + 'vectors';
end;

procedure RunAll;
begin
  if ParamCount >= 1 then
    VectorDir := ParamStr(1)
  else
    VectorDir := DefaultVectorDir;
  WriteLn('ChaChaPascal tests - active kernel: ', ChaChaActiveKernelName);
  try
    Section('KAT ChaCha (RFC 8439, XChaCha, Strombergson)', 'kat_chacha.txt', 'stream', CheckStream);
    Section('KAT HChaCha', 'kat_chacha.txt', 'hchacha', CheckHChaCha);
    Section('KAT Poly1305', 'kat_poly1305.txt', 'poly1305', CheckPoly);
    Section('Wycheproof ChaCha20-Poly1305', 'wycheproof_chacha20_poly1305.txt', 'aead', CheckAEAD);
    Section('Wycheproof XChaCha20-Poly1305', 'wycheproof_xchacha20_poly1305.txt', 'aead', CheckAEAD);
    Section('Cross-check streams', 'crosscheck.txt', 'stream', CheckStream);
    Section('Cross-check HChaCha', 'crosscheck.txt', 'hchacha', CheckHChaCha);
    Section('Cross-check Poly1305', 'crosscheck.txt', 'poly1305', CheckPoly);
    Section('Cross-check AEAD', 'crosscheck.txt', 'aead', CheckAEAD);
    Section('Cross-check deterministic RNG', 'crosscheck.txt', 'random', CheckRandomVector);
    TestErrors;
    TestIETFLimit;
    TestBurn;
    TestKernelsAgree;
    TestRandomBehaviour;
    TestThreads;
{$IFDEF FPC}
{$IFDEF UNIX}
    TestFork;
{$ENDIF}
{$ENDIF}
  except
    on E: Exception do
    begin
      Inc(Failed);
      WriteLn('  EXCEPTION: ', E.ClassName, ': ', E.Message);
    end;
  end;
  WriteLn;
  WriteLn(Format('%d passed, %d failed', [Passed, Failed]));
end;

begin
  Passed := 0;
  Failed := 0;
  RunAll;
  VectorDir := ''; // Halt skips finalisation of program globals
  if Failed > 255 then
    Failed := 255;
  Halt(Failed);
end.
