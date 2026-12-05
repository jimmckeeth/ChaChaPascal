unit Holon.ChaCha;

{ ChaChaPascal - low-level ChaCha primitives.

  This unit holds the portable pure-Pascal permutation, state setup, HChaCha
  and the kernel dispatch table. Higher-level units (Holon.ChaCha.Cipher,
  Holon.ChaCha.AEAD, Holon.ChaCha.Random) only ever generate keystream through
  ChaChaBlocks, so a platform-specific kernel registered here accelerates
  every one of them.

  ChaCha was designed by Daniel J. Bernstein: https://cr.yp.to/chacha.html }

{$I Holon.ChaCha.inc}

interface

uses
  SysUtils;

const
  CHACHA_BLOCK_SIZE = 64;
  CHACHA_KEY_SIZE = 32;
  CHACHA_KEY_SIZE_128 = 16;
  CHACHA_NONCE_SIZE_ORIGINAL = 8;
  CHACHA_NONCE_SIZE_IETF = 12;
  CHACHA_NONCE_SIZE_X = 24;
  HCHACHA_NONCE_SIZE = 16;

  // "expand 32-byte k" and "expand 16-byte k"
  CHACHA_SIGMA: array[0..3] of Cardinal = ($61707865, $3320646E, $79622D32, $6B206574);
  CHACHA_TAU: array[0..3] of Cardinal = ($61707865, $3120646E, $79622D36, $6B206574);

type
  EChaChaError = class(Exception);
  EChaChaCounterOverflow = class(EChaChaError);

  TChaChaState = array[0..15] of Cardinal;
  PChaChaState = ^TChaChaState;

  TChaChaKey = array[0..CHACHA_KEY_SIZE - 1] of Byte;

  { Number of rounds. ChaCha20 is the standard; ChaCha12 and ChaCha8 trade
    security margin for speed. }
  TChaChaRounds = (crChaCha8, crChaCha12, crChaCha20);

  { Kernel signature. Processes Blocks consecutive 64-byte blocks starting at
    the counter held in State[12..13] (treated as one 64-bit little-endian
    counter) and leaves State advanced by Blocks.
    Input = nil  -> write raw keystream to Output.
    Input <> nil -> Output := Input xor keystream (Input = Output is allowed).
    Input/Output need not be aligned. }
  TChaChaBlocksProc = procedure(var State: TChaChaState; DoubleRounds: Integer;
    Input, Output: PByte; Blocks: NativeUInt);

  TChaChaKernel = record
    Name: string;
    Blocks: TChaChaBlocksProc;
  end;

var
  { The active kernel. Selected at unit initialisation; change it only before
    other threads start using the library. }
  ChaChaBlocks: TChaChaBlocksProc;

function ChaChaDoubleRounds(Rounds: TChaChaRounds): Integer; inline;
function ChaChaRoundCount(Rounds: TChaChaRounds): Integer;

function Rotl32(X: Cardinal; N: Byte): Cardinal; inline;
function LoadLE32(P: PByte): Cardinal; {$IFDEF HOLON_CHACHA_FAST_LE}inline;{$ENDIF}
procedure StoreLE32(P: PByte; V: Cardinal); {$IFDEF HOLON_CHACHA_FAST_LE}inline;{$ENDIF}

{ Fill State for the given key (16 or 32 bytes) and nonce (8 or 12 bytes).
  With an 8-byte nonce Counter is a 64-bit block counter (DJB layout); with a
  12-byte nonce it must fit in 32 bits (RFC 8439 layout). }
procedure ChaChaInitState(out State: TChaChaState; Key: PByte; KeyLen: Integer;
  Nonce: PByte; NonceLen: Integer; Counter: UInt64);

{ HChaCha (used by XChaCha): derives a 32-byte subkey from a 32-byte key and
  a 16-byte nonce. }
procedure HChaCha(Key, Nonce16: PByte; DoubleRounds: Integer; SubKey: PByte);

{ Raw block function: Output := permutation(Input) + Input. Mostly for tests. }
procedure ChaChaBlockWords(const Input: TChaChaState; out Output: TChaChaState;
  DoubleRounds: Integer);

{ XOR (or, with Src = nil, generate) Len bytes of keystream. Whole blocks go
  through ChaChaBlocks; a trailing partial block discards the rest of its
  keystream. State ends advanced past every block touched. }
procedure ChaChaXorStream(var State: TChaChaState; DoubleRounds: Integer;
  Src, Dst: PByte; Len: NativeUInt);

{ The portable reference kernel. Always available. }
procedure ChaChaBlocksPas(var State: TChaChaState; DoubleRounds: Integer;
  Input, Output: PByte; Blocks: NativeUInt);

{ Kernel registry. Platform units call ChaChaRegisterKernel from their
  initialization section; the most recently registered kernel whose
  MakeActive flag was set becomes active. }
procedure ChaChaRegisterKernel(const Name: string; Proc: TChaChaBlocksProc;
  MakeActive: Boolean);
function ChaChaKernelCount: Integer;
function ChaChaKernelAt(Index: Integer): TChaChaKernel;
function ChaChaSelectKernel(const Name: string): Boolean;
function ChaChaActiveKernelName: string;

{ Utilities shared by the library. }
procedure Wipe(var Buffer; Count: NativeUInt);
function ConstantTimeEqual(A, B: PByte; Len: NativeUInt): Boolean;

implementation

var
  Kernels: array of TChaChaKernel;
  ActiveKernel: Integer = -1;

function ChaChaDoubleRounds(Rounds: TChaChaRounds): Integer;
begin
  case Rounds of
    crChaCha8: Result := 4;
    crChaCha12: Result := 6;
  else
    Result := 10;
  end;
end;

function ChaChaRoundCount(Rounds: TChaChaRounds): Integer;
begin
  Result := ChaChaDoubleRounds(Rounds) * 2;
end;

function Rotl32(X: Cardinal; N: Byte): Cardinal;
begin
{$IFDEF FPC}
  Result := RolDWord(X, N);
{$ELSE}
  Result := (X shl N) or (X shr (32 - N));
{$ENDIF}
end;

function LoadLE32(P: PByte): Cardinal;
begin
{$IFDEF HOLON_CHACHA_FAST_LE}
  Result := PCardinal(P)^;
{$ELSE}
  Result := Cardinal(P[0]) or (Cardinal(P[1]) shl 8) or (Cardinal(P[2]) shl 16) or
    (Cardinal(P[3]) shl 24);
{$ENDIF}
end;

procedure StoreLE32(P: PByte; V: Cardinal);
begin
{$IFDEF HOLON_CHACHA_FAST_LE}
  PCardinal(P)^ := V;
{$ELSE}
  P[0] := Byte(V);
  P[1] := Byte(V shr 8);
  P[2] := Byte(V shr 16);
  P[3] := Byte(V shr 24);
{$ENDIF}
end;

procedure ChaChaInitState(out State: TChaChaState; Key: PByte; KeyLen: Integer;
  Nonce: PByte; NonceLen: Integer; Counter: UInt64);
var
  i: Integer;
begin
  case KeyLen of
    CHACHA_KEY_SIZE:
      begin
        for i := 0 to 3 do
          State[i] := CHACHA_SIGMA[i];
        for i := 0 to 7 do
          State[4 + i] := LoadLE32(Key + 4 * i);
      end;
    CHACHA_KEY_SIZE_128:
      begin
        for i := 0 to 3 do
          State[i] := CHACHA_TAU[i];
        for i := 0 to 3 do
        begin
          State[4 + i] := LoadLE32(Key + 4 * i);
          State[8 + i] := State[4 + i];
        end;
      end;
  else
    raise EChaChaError.CreateFmt('ChaCha key must be 16 or 32 bytes, got %d', [KeyLen]);
  end;

  case NonceLen of
    CHACHA_NONCE_SIZE_ORIGINAL:
      begin
        State[12] := Cardinal(Counter);
        State[13] := Cardinal(Counter shr 32);
        State[14] := LoadLE32(Nonce);
        State[15] := LoadLE32(Nonce + 4);
      end;
    CHACHA_NONCE_SIZE_IETF:
      begin
        if Counter > $FFFFFFFF then
          raise EChaChaCounterOverflow.Create('IETF ChaCha counter must fit in 32 bits');
        State[12] := Cardinal(Counter);
        State[13] := LoadLE32(Nonce);
        State[14] := LoadLE32(Nonce + 4);
        State[15] := LoadLE32(Nonce + 8);
      end;
  else
    raise EChaChaError.CreateFmt('ChaCha nonce must be 8 or 12 bytes, got %d', [NonceLen]);
  end;
end;

procedure HChaCha(Key, Nonce16: PByte; DoubleRounds: Integer; SubKey: PByte);
var
  x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15: Cardinal;
  i: Integer;
begin
  x0 := CHACHA_SIGMA[0];
  x1 := CHACHA_SIGMA[1];
  x2 := CHACHA_SIGMA[2];
  x3 := CHACHA_SIGMA[3];
  x4 := LoadLE32(Key);
  x5 := LoadLE32(Key + 4);
  x6 := LoadLE32(Key + 8);
  x7 := LoadLE32(Key + 12);
  x8 := LoadLE32(Key + 16);
  x9 := LoadLE32(Key + 20);
  x10 := LoadLE32(Key + 24);
  x11 := LoadLE32(Key + 28);
  x12 := LoadLE32(Nonce16);
  x13 := LoadLE32(Nonce16 + 4);
  x14 := LoadLE32(Nonce16 + 8);
  x15 := LoadLE32(Nonce16 + 12);
  for i := 1 to DoubleRounds do
  begin
    {$I Holon.ChaCha.DoubleRound.inc}
  end;
  // No feed-forward: output rows 0 and 3 of the permuted state.
  StoreLE32(SubKey, x0);
  StoreLE32(SubKey + 4, x1);
  StoreLE32(SubKey + 8, x2);
  StoreLE32(SubKey + 12, x3);
  StoreLE32(SubKey + 16, x12);
  StoreLE32(SubKey + 20, x13);
  StoreLE32(SubKey + 24, x14);
  StoreLE32(SubKey + 28, x15);
end;

procedure ChaChaBlockWords(const Input: TChaChaState; out Output: TChaChaState;
  DoubleRounds: Integer);
var
  x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15: Cardinal;
  i: Integer;
begin
  x0 := Input[0]; x1 := Input[1]; x2 := Input[2]; x3 := Input[3];
  x4 := Input[4]; x5 := Input[5]; x6 := Input[6]; x7 := Input[7];
  x8 := Input[8]; x9 := Input[9]; x10 := Input[10]; x11 := Input[11];
  x12 := Input[12]; x13 := Input[13]; x14 := Input[14]; x15 := Input[15];
  for i := 1 to DoubleRounds do
  begin
    {$I Holon.ChaCha.DoubleRound.inc}
  end;
  Output[0] := x0 + Input[0]; Output[1] := x1 + Input[1];
  Output[2] := x2 + Input[2]; Output[3] := x3 + Input[3];
  Output[4] := x4 + Input[4]; Output[5] := x5 + Input[5];
  Output[6] := x6 + Input[6]; Output[7] := x7 + Input[7];
  Output[8] := x8 + Input[8]; Output[9] := x9 + Input[9];
  Output[10] := x10 + Input[10]; Output[11] := x11 + Input[11];
  Output[12] := x12 + Input[12]; Output[13] := x13 + Input[13];
  Output[14] := x14 + Input[14]; Output[15] := x15 + Input[15];
end;

procedure ChaChaBlocksPas(var State: TChaChaState; DoubleRounds: Integer;
  Input, Output: PByte; Blocks: NativeUInt);
var
  x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15: Cardinal;
  i: Integer;
  K: TChaChaState;
begin
  while Blocks > 0 do
  begin
    x0 := State[0]; x1 := State[1]; x2 := State[2]; x3 := State[3];
    x4 := State[4]; x5 := State[5]; x6 := State[6]; x7 := State[7];
    x8 := State[8]; x9 := State[9]; x10 := State[10]; x11 := State[11];
    x12 := State[12]; x13 := State[13]; x14 := State[14]; x15 := State[15];
    for i := 1 to DoubleRounds do
    begin
      {$I Holon.ChaCha.DoubleRound.inc}
    end;
    K[0] := x0 + State[0]; K[1] := x1 + State[1];
    K[2] := x2 + State[2]; K[3] := x3 + State[3];
    K[4] := x4 + State[4]; K[5] := x5 + State[5];
    K[6] := x6 + State[6]; K[7] := x7 + State[7];
    K[8] := x8 + State[8]; K[9] := x9 + State[9];
    K[10] := x10 + State[10]; K[11] := x11 + State[11];
    K[12] := x12 + State[12]; K[13] := x13 + State[13];
    K[14] := x14 + State[14]; K[15] := x15 + State[15];

    if Input = nil then
    begin
{$IFDEF HOLON_CHACHA_FAST_LE}
      for i := 0 to 15 do
        PCardinal(Output)[i] := K[i];
{$ELSE}
      for i := 0 to 15 do
        StoreLE32(Output + 4 * i, K[i]);
{$ENDIF}
    end
    else
    begin
{$IFDEF HOLON_CHACHA_FAST_LE}
      for i := 0 to 15 do
        PCardinal(Output)[i] := PCardinal(Input)[i] xor K[i];
{$ELSE}
      for i := 0 to 15 do
        StoreLE32(Output + 4 * i, LoadLE32(Input + 4 * i) xor K[i]);
{$ENDIF}
      Inc(Input, CHACHA_BLOCK_SIZE);
    end;
    Inc(Output, CHACHA_BLOCK_SIZE);

    State[12] := State[12] + 1;
    if State[12] = 0 then
      State[13] := State[13] + 1;
    Dec(Blocks);
  end;
  Wipe(K, SizeOf(K));
end;

procedure ChaChaXorStream(var State: TChaChaState; DoubleRounds: Integer;
  Src, Dst: PByte; Len: NativeUInt);
var
  Full: NativeUInt;
  i: Integer;
  Tmp: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
begin
  Full := Len div CHACHA_BLOCK_SIZE;
  if Full > 0 then
  begin
    ChaChaBlocks(State, DoubleRounds, Src, Dst, Full);
    if Src <> nil then
      Inc(Src, Full * CHACHA_BLOCK_SIZE);
    Inc(Dst, Full * CHACHA_BLOCK_SIZE);
    Dec(Len, Full * CHACHA_BLOCK_SIZE);
  end;
  if Len > 0 then
  begin
    ChaChaBlocks(State, DoubleRounds, nil, @Tmp[0], 1);
    if Src = nil then
      Move(Tmp[0], Dst^, Len)
    else
      for i := 0 to Integer(Len) - 1 do
        Dst[i] := Src[i] xor Tmp[i];
    Wipe(Tmp, SizeOf(Tmp));
  end;
end;

{ ---- kernel registry ---- }

procedure ChaChaRegisterKernel(const Name: string; Proc: TChaChaBlocksProc;
  MakeActive: Boolean);
var
  n: Integer;
begin
  n := Length(Kernels);
  SetLength(Kernels, n + 1);
  Kernels[n].Name := Name;
  Kernels[n].Blocks := Proc;
  if MakeActive or (ActiveKernel < 0) then
  begin
    ActiveKernel := n;
    ChaChaBlocks := Proc;
  end;
end;

function ChaChaKernelCount: Integer;
begin
  Result := Length(Kernels);
end;

function ChaChaKernelAt(Index: Integer): TChaChaKernel;
begin
  Result := Kernels[Index];
end;

function ChaChaSelectKernel(const Name: string): Boolean;
var
  i: Integer;
begin
  for i := 0 to High(Kernels) do
    if SameText(Kernels[i].Name, Name) then
    begin
      ActiveKernel := i;
      ChaChaBlocks := Kernels[i].Blocks;
      Exit(True);
    end;
  Result := False;
end;

function ChaChaActiveKernelName: string;
begin
  if ActiveKernel >= 0 then
    Result := Kernels[ActiveKernel].Name
  else
    Result := '';
end;

{ ---- utilities ---- }

procedure Wipe(var Buffer; Count: NativeUInt);
begin
  // FillChar is an out-of-line RTL call that neither Delphi nor FPC removes
  // as a dead store, which is what key erasure needs.
  if Count > 0 then
    FillChar(Buffer, Count, 0);
end;

function ConstantTimeEqual(A, B: PByte; Len: NativeUInt): Boolean;
var
  Diff: Cardinal;
  i: NativeUInt;
begin
  Diff := 0;
  i := 0;
  while i < Len do
  begin
    Diff := Diff or (A[i] xor B[i]);
    Inc(i);
  end;
  Result := Diff = 0;
end;

initialization
  ChaChaRegisterKernel('Pascal', ChaChaBlocksPas, True);

end.
