unit Holon.ChaCha.Random;

{ ChaChaPascal - ChaCha-based cryptographically secure random generator.

  Design: Bernstein's "fast-key-erasure" RNG
  (https://blog.cr.yp.to/20170723-random.html), the construction behind
  OpenBSD arc4random:

    * A 32-byte key K is the only long-lived secret.
    * A refill generates RANDOM_BUFFER_BLOCKS blocks of ChaCha keystream
      under K (nonce 0, counter 0). The first 32 bytes immediately replace K
      and are wiped; the rest is handed out.
    * Every byte handed out is wiped from the buffer, so compromising the
      process later reveals nothing about earlier output.
    * Requests larger than the buffer are generated straight into the
      caller's memory: block 0 becomes the next key, blocks 1.. are output.
    * Fresh OS entropy is mixed into K every RESEED_INTERVAL bytes, on
      Reseed, and (POSIX) when a fork is detected.

  Instances are NOT thread-safe. Give each thread its own instance, or use
  ThreadRandom, which lazily creates one per thread.

  Entropy comes from a TChaChaEntropyProc. Assign DefaultEntropySource once
  at start-up (for example from your OS seeding library); instances created
  without an explicit source use it. }

{$I Holon.ChaCha.inc}

interface

uses
  SysUtils, Holon.ChaCha;

const
  RANDOM_BUFFER_BLOCKS = 16;                         // 1 KiB buffer
  RANDOM_BUFFER_SIZE = RANDOM_BUFFER_BLOCKS * CHACHA_BLOCK_SIZE;
  RANDOM_RESEED_INTERVAL = UInt64(16) * 1024 * 1024; // bytes between reseeds
  RANDOM_SEED_SIZE = CHACHA_KEY_SIZE;

type
  { Must fill Buffer with Count bytes of cryptographic-quality entropy, or
    raise. Never return silently on failure. }
  TChaChaEntropyProc = procedure(var Buffer; Count: Integer);

  TChaChaSeed = array[0..RANDOM_SEED_SIZE - 1] of Byte;

  IChaChaRandom = interface
    ['{A0E8CF9F-4C69-4B73-9909-47825343CB5D}']
    procedure GetBytes(var Buffer; Count: NativeUInt); overload;
    function GetBytes(Count: Integer): TBytes; overload;
    function NextUInt32: Cardinal;
    function NextUInt64: UInt64;
    { Uniform in [0, Bound). Bound = 0 returns 0. No modulo bias. }
    function NextBelow(Bound: Cardinal): Cardinal;
    { Uniform in [Min, Max] inclusive. }
    function NextRange(Min, Max: Integer): Integer;
    { Uniform in [0, 1) with 53 random bits. }
    function NextDouble: Double;
    { Mix fresh entropy from the entropy source into the key now. }
    procedure Reseed;
    { Mix caller-supplied data into the key. Never reduces security. }
    procedure AddEntropy(const Data; Count: NativeUInt);
  end;

  TChaChaRandom = class(TInterfacedObject, IChaChaRandom)
  private
    FKey: TChaChaKey;
    FBuffer: array[0..RANDOM_BUFFER_SIZE - 1] of Byte;
    FAvail: Integer;                // unread bytes at the end of FBuffer
    FDoubleRounds: Integer;
    FEntropy: TChaChaEntropyProc;
    FDeterministic: Boolean;
    FSinceReseed: UInt64;
    FForkDetection: Boolean;
{$IFDEF UNIX}
    FPid: Integer;
{$ELSE}
  {$IFDEF POSIX}
    FPid: Integer;
  {$ENDIF}
{$ENDIF}
    procedure InitKeyState(out State: TChaChaState);
    procedure Refill;
    procedure GenerateDirect(Dst: PByte; Len: NativeUInt);
    procedure MixIntoKey(Data: PByte; Len: NativeUInt);
    procedure CheckHealth;
    procedure RecordPid;
  public
    { Seeded from DefaultEntropySource (raises if none is assigned). }
    constructor Create(Rounds: TChaChaRounds = crChaCha20); overload;
    { Seeded from the given source. }
    constructor Create(Entropy: TChaChaEntropyProc; Rounds: TChaChaRounds = crChaCha20); overload;
    { Reproducible stream from a fixed seed: never reseeds and ignores forks.
      For tests and simulations only - not for secrets. }
    constructor CreateDeterministic(const Seed: TChaChaSeed;
      Rounds: TChaChaRounds = crChaCha20);
    destructor Destroy; override;

    procedure GetBytes(var Buffer; Count: NativeUInt); overload;
    function GetBytes(Count: Integer): TBytes; overload;
    function NextUInt32: Cardinal;
    function NextUInt64: UInt64;
    function NextBelow(Bound: Cardinal): Cardinal;
    function NextRange(Min, Max: Integer): Integer;
    function NextDouble: Double;
    procedure Reseed;
    procedure AddEntropy(const Data; Count: NativeUInt);

    { POSIX only: compare the process id on every call and reseed in a forked
      child. Costs one getpid() per call; enabled by default. }
    property ForkDetection: Boolean read FForkDetection write FForkDetection;
  end;

var
  { Assign once at start-up, e.g. to a wrapper around your OS seeding
    library. Used by TChaChaRandom.Create and ThreadRandom. }
  DefaultEntropySource: TChaChaEntropyProc = nil;

{ Per-thread generator, created on first use in each thread. }
function ThreadRandom: IChaChaRandom;
{ Wipe and free the calling thread's generator. Call before a worker thread
  exits; otherwise its state is only released at program shutdown. }
procedure ReleaseThreadRandom;

implementation

{$IFDEF FPC}
  {$IFDEF UNIX}
uses
  BaseUnix;
  {$ENDIF}
{$ELSE}
  {$IFDEF POSIX}
uses
  Posix.Unistd;
  {$ENDIF}
{$ENDIF}

{ TChaChaRandom }

constructor TChaChaRandom.Create(Rounds: TChaChaRounds);
begin
  Create(DefaultEntropySource, Rounds);
end;

constructor TChaChaRandom.Create(Entropy: TChaChaEntropyProc; Rounds: TChaChaRounds);
var
  Seed: TChaChaSeed;
begin
  inherited Create;
  if not Assigned(Entropy) then
    raise EChaChaError.Create('TChaChaRandom: no entropy source. Assign ' +
      'Holon.ChaCha.Random.DefaultEntropySource or pass one to the constructor.');
  FEntropy := Entropy;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  FForkDetection := True;
  FEntropy(Seed, SizeOf(Seed));
  Move(Seed[0], FKey[0], SizeOf(FKey));
  Wipe(Seed, SizeOf(Seed));
  RecordPid;
end;

constructor TChaChaRandom.CreateDeterministic(const Seed: TChaChaSeed; Rounds: TChaChaRounds);
begin
  inherited Create;
  FDeterministic := True;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  Move(Seed[0], FKey[0], SizeOf(FKey));
end;

destructor TChaChaRandom.Destroy;
begin
  Wipe(FKey, SizeOf(FKey));
  Wipe(FBuffer, SizeOf(FBuffer));
  FAvail := 0;
  inherited;
end;

procedure TChaChaRandom.RecordPid;
begin
{$IFDEF FPC}
  {$IFDEF UNIX}
  FPid := FpGetpid;
  {$ENDIF}
{$ELSE}
  {$IFDEF POSIX}
  FPid := getpid;
  {$ENDIF}
{$ENDIF}
end;

procedure TChaChaRandom.InitKeyState(out State: TChaChaState);
var
  Zero: UInt64;
begin
  Zero := 0;
  ChaChaInitState(State, @FKey[0], CHACHA_KEY_SIZE, @Zero, CHACHA_NONCE_SIZE_ORIGINAL, 0);
end;

procedure TChaChaRandom.MixIntoKey(Data: PByte; Len: NativeUInt);
var
  State: TChaChaState;
  Block: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
  i: Integer;
  Chunk: NativeUInt;
begin
  // New key = keystream(K)[0..31] xor data, folded 32 bytes at a time. The
  // keystream step makes the new key unrelated to the old one even when the
  // data is attacker-chosen; buffered output is discarded.
  repeat
    InitKeyState(State);
    ChaChaBlocks(State, FDoubleRounds, nil, @Block[0], 1);
    Chunk := Len;
    if Chunk > CHACHA_KEY_SIZE then
      Chunk := CHACHA_KEY_SIZE;
    for i := 0 to Integer(Chunk) - 1 do
      Block[i] := Block[i] xor Data[i];
    Move(Block[0], FKey[0], CHACHA_KEY_SIZE);
    Inc(Data, Chunk);
    Dec(Len, Chunk);
  until Len = 0;
  Wipe(Block, SizeOf(Block));
  Wipe(State, SizeOf(State));
  Wipe(FBuffer, SizeOf(FBuffer));
  FAvail := 0;
end;

procedure TChaChaRandom.Reseed;
var
  Seed: TChaChaSeed;
begin
  if FDeterministic or not Assigned(FEntropy) then
    Exit;
  FEntropy(Seed, SizeOf(Seed));
  MixIntoKey(@Seed[0], SizeOf(Seed));
  Wipe(Seed, SizeOf(Seed));
  FSinceReseed := 0;
  RecordPid;
end;

procedure TChaChaRandom.AddEntropy(const Data; Count: NativeUInt);
begin
  if Count > 0 then
    MixIntoKey(@Data, Count);
end;

procedure TChaChaRandom.CheckHealth;
begin
  if FDeterministic then
    Exit;
{$IFDEF FPC}
  {$IFDEF UNIX}
  if FForkDetection and (FpGetpid <> FPid) then
    Reseed;
  {$ENDIF}
{$ELSE}
  {$IFDEF POSIX}
  if FForkDetection and (getpid <> FPid) then
    Reseed;
  {$ENDIF}
{$ENDIF}
  if FSinceReseed >= RANDOM_RESEED_INTERVAL then
    Reseed;
end;

procedure TChaChaRandom.Refill;
var
  State: TChaChaState;
begin
  InitKeyState(State);
  ChaChaBlocks(State, FDoubleRounds, nil, @FBuffer[0], RANDOM_BUFFER_BLOCKS);
  Wipe(State, SizeOf(State));
  Move(FBuffer[0], FKey[0], CHACHA_KEY_SIZE);
  Wipe(FBuffer[0], CHACHA_KEY_SIZE);
  FAvail := RANDOM_BUFFER_SIZE - CHACHA_KEY_SIZE;
end;

procedure TChaChaRandom.GenerateDirect(Dst: PByte; Len: NativeUInt);
var
  State: TChaChaState;
  Block0: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
begin
  InitKeyState(State);
  ChaChaBlocks(State, FDoubleRounds, nil, @Block0[0], 1);
  // State now sits at counter 1: the caller's bytes never overlap the next key.
  ChaChaXorStream(State, FDoubleRounds, nil, Dst, Len);
  Move(Block0[0], FKey[0], CHACHA_KEY_SIZE);
  Wipe(Block0, SizeOf(Block0));
  Wipe(State, SizeOf(State));
end;

procedure TChaChaRandom.GetBytes(var Buffer; Count: NativeUInt);
var
  Dst: PByte;
  n: NativeUInt;
  Src: PByte;
begin
  if Count = 0 then
    Exit;
  CheckHealth;
  Inc(FSinceReseed, Count);
  Dst := @Buffer;

  if Count > NativeUInt(RANDOM_BUFFER_SIZE - CHACHA_KEY_SIZE) then
  begin
    // Large request: use what is buffered, then generate in place.
    n := NativeUInt(FAvail);
    if n > 0 then
    begin
      Src := @FBuffer[RANDOM_BUFFER_SIZE - FAvail];
      Move(Src^, Dst^, n);
      Wipe(Src^, n);
      FAvail := 0;
      Inc(Dst, n);
      Dec(Count, n);
    end;
    GenerateDirect(Dst, Count);
    Exit;
  end;

  while Count > 0 do
  begin
    if FAvail = 0 then
      Refill;
    n := NativeUInt(FAvail);
    if n > Count then
      n := Count;
    Src := @FBuffer[RANDOM_BUFFER_SIZE - FAvail];
    Move(Src^, Dst^, n);
    Wipe(Src^, n);
    Dec(FAvail, Integer(n));
    Inc(Dst, n);
    Dec(Count, n);
  end;
end;

function TChaChaRandom.GetBytes(Count: Integer): TBytes;
begin
  if Count < 0 then
    raise EChaChaError.Create('Negative byte count');
  SetLength(Result, Count);
  if Count > 0 then
    GetBytes(Result[0], Count);
end;

function TChaChaRandom.NextUInt32: Cardinal;
begin
  GetBytes(Result, SizeOf(Result));
end;

function TChaChaRandom.NextUInt64: UInt64;
begin
  GetBytes(Result, SizeOf(Result));
end;

function TChaChaRandom.NextBelow(Bound: Cardinal): Cardinal;
var
  M: UInt64;
  L, Threshold: Cardinal;
begin
  // Lemire, "Fast Random Integer Generation in an Interval" (2019).
  if Bound = 0 then
    Exit(0);
  M := UInt64(NextUInt32) * Bound;
  L := Cardinal(M);
  if L < Bound then
  begin
    Threshold := Cardinal(UInt64($100000000) mod Bound);
    while L < Threshold do
    begin
      M := UInt64(NextUInt32) * Bound;
      L := Cardinal(M);
    end;
  end;
  Result := Cardinal(M shr 32);
end;

function TChaChaRandom.NextRange(Min, Max: Integer): Integer;
var
  Span: Int64;
begin
  if Max < Min then
    raise EChaChaError.Create('NextRange: Max < Min');
  Span := Int64(Max) - Int64(Min) + 1;
  if Span > $FFFFFFFF then
    Result := Integer(NextUInt32)
  else
    Result := Integer(Int64(Min) + NextBelow(Cardinal(Span)));
end;

function TChaChaRandom.NextDouble: Double;
begin
  Result := Int64(NextUInt64 shr 11) * (1.0 / 9007199254740992.0); // 2^-53
end;

{ ---- per-thread instances ---- }

threadvar
  ThreadInstance: TChaChaRandom;

function ThreadRandom: IChaChaRandom;
var
  R: TChaChaRandom;
begin
  R := ThreadInstance;
  if R = nil then
  begin
    R := TChaChaRandom.Create;
    R._AddRef; // owned by the thread slot until ReleaseThreadRandom
    ThreadInstance := R;
  end;
  Result := R;
end;

procedure ReleaseThreadRandom;
var
  R: TChaChaRandom;
begin
  R := ThreadInstance;
  if R <> nil then
  begin
    ThreadInstance := nil;
    R._Release;
  end;
end;

initialization

finalization
  ReleaseThreadRandom;

end.
