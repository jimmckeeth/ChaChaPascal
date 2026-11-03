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
      Reseed, and in a forked child.

  Fork safety. A forked child must never repeat its parent's output.
    * Linux and Android (kernel 4.14+): the key and buffer live on their own
      page, marked MADV_WIPEONFORK. The kernel gives the child a zeroed page,
      so the check is a single memory read, and the child never holds the
      parent's key. The page is also excluded from core dumps and, where the
      memlock limit allows, locked out of swap.
    * Other POSIX systems, or Linux kernels that refuse the advice: getpid()
      is compared on every call (see ForkDetection).
    * Windows has no fork.
  ForkProtection reports which mechanism an instance uses.
  Define HOLON_CHACHA_NO_WIPEONFORK to force the getpid() fallback.

  Instances are NOT thread-safe. Give each thread its own instance, or use
  ThreadRandom, which lazily creates one per thread.

  Entropy comes from a TChaChaEntropyProc. Assign DefaultEntropySource once
  at start-up, or add Holon.ChaCha.Random.CSRNG to a Delphi project;
  instances created without an explicit source use it. }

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

  { How an instance notices that it is running in a forked child. }
  TForkProtection = (
    fpNone,        // not needed (Windows) or not wanted (deterministic mode)
    fpProcessId,   // getpid() on every call, while ForkDetection is True
    fpWipeOnFork); // kernel zeroes the state page in the child

  { Everything secret lives here, so it can sit on its own page. }
  TRandomSecrets = record
    Key: TChaChaKey;
    Avail: Integer;      // unread bytes at the end of Buffer
    Seeded: Cardinal;    // SEEDED_MARK while valid; 0 in a wiped child
    Buffer: array[0..RANDOM_BUFFER_SIZE - 1] of Byte;
  end;
  PRandomSecrets = ^TRandomSecrets;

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
    FS: PRandomSecrets;
    FMapped: Boolean;               // FS is an mmap'd page, not heap memory
    FProtection: TForkProtection;
    FDoubleRounds: Integer;
    FEntropy: TChaChaEntropyProc;
    FDeterministic: Boolean;
    FSinceReseed: UInt64;
    FForkDetection: Boolean;
    FPid: Integer;
    procedure AllocateSecrets(WantWipeOnFork: Boolean);
    procedure InitKeyState(out State: TChaChaState);
    procedure Refill;
    procedure GenerateDirect(Dst: PByte; Len: NativeUInt);
    procedure MixIntoKey(Data: PByte; Len: NativeUInt);
    procedure SeedFresh;
    procedure CheckHealth; {$IFDEF FPC}inline;{$ENDIF}
    procedure ForkCheckSlow;
  public
    { Seeded from DefaultEntropySource (raises if none is assigned). }
    constructor Create(Rounds: TChaChaRounds = crChaCha20); overload;
    { Seeded from the given source. }
    constructor Create(Entropy: TChaChaEntropyProc; Rounds: TChaChaRounds = crChaCha20); overload;
    { Reproducible stream from a fixed seed: never reseeds and ignores forks
      (a child continues the parent's stream). For tests and simulations
      only - not for secrets. }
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

    { Only consulted when ForkProtection = fpProcessId: compare the process
      id on every call and reseed in a forked child. Costs one getpid() per
      call; enabled by default. Wipe-on-fork protection cannot be disabled. }
    property ForkDetection: Boolean read FForkDetection write FForkDetection;
    property ForkProtection: TForkProtection read FProtection;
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

{$IFNDEF HOLON_CHACHA_NO_WIPEONFORK}
  {$IF defined(LINUX) or defined(ANDROID)}
    {$DEFINE HOLON_CHACHA_WIPEONFORK}
  {$IFEND}
{$ENDIF}

{$IFDEF FPC}
  {$IFDEF UNIX}
uses
  BaseUnix{$IFDEF HOLON_CHACHA_WIPEONFORK}, Syscall{$ENDIF};
    {$DEFINE HOLON_CHACHA_HAS_PID}
  {$ENDIF}
{$ELSE}
  {$IFDEF POSIX}
uses
  Posix.Base, Posix.Unistd, Posix.SysMman;
    {$DEFINE HOLON_CHACHA_HAS_PID}
  {$ENDIF}
{$ENDIF}

const
  SEEDED_MARK = $5EEDED01;

{ ---- page allocation (Linux / Android) ---- }

{$IFDEF HOLON_CHACHA_WIPEONFORK}
const
  MADV_DONTDUMP = 16;
  MADV_WIPEONFORK = 18;
  // A multiple of 4 KiB; on 16 KiB-page systems mmap still returns a whole
  // page of its own, and madvise rounds the length up to it.
  SECRETS_MAP_SIZE = ((SizeOf(TRandomSecrets) + 4095) div 4096) * 4096;

  {$IFNDEF FPC}
    {$WARN SYMBOL_PLATFORM OFF}
function libc_madvise(Addr: Pointer; Len: NativeUInt; Advice: Integer): Integer; cdecl;
  external libc name _PU + 'madvise';
  {$ENDIF}

function MapSecretsPage: Pointer;
begin
{$IFDEF FPC}
  Result := Fpmmap(nil, SECRETS_MAP_SIZE, PROT_READ or PROT_WRITE,
    MAP_PRIVATE or MAP_ANONYMOUS, -1, 0);
{$ELSE}
  Result := mmap(nil, SECRETS_MAP_SIZE, PROT_READ or PROT_WRITE,
    MAP_PRIVATE or MAP_ANONYMOUS, -1, 0);
{$ENDIF}
  if Result = MAP_FAILED then
    Result := nil;
end;

function AdvisePage(P: Pointer; Advice: Integer): Boolean;
begin
{$IFDEF FPC}
  Result := do_syscall(syscall_nr_madvise, TSysParam(P), TSysParam(SECRETS_MAP_SIZE),
    TSysParam(Advice)) = 0;
{$ELSE}
  Result := libc_madvise(P, SECRETS_MAP_SIZE, Advice) = 0;
{$ENDIF}
end;

procedure LockPage(P: Pointer);
begin
  // Best effort: RLIMIT_MEMLOCK is often only 64 KiB, so failure is normal.
{$IFDEF FPC}
  do_syscall(syscall_nr_mlock, TSysParam(P), TSysParam(SECRETS_MAP_SIZE));
{$ELSE}
  mlock(P, SECRETS_MAP_SIZE);
{$ENDIF}
end;

procedure UnmapSecretsPage(P: Pointer);
begin
{$IFDEF FPC}
  Fpmunmap(P, SECRETS_MAP_SIZE);
{$ELSE}
  munmap(P, SECRETS_MAP_SIZE);
{$ENDIF}
end;
{$ENDIF}

function CurrentPid: Integer;
begin
{$IFDEF HOLON_CHACHA_HAS_PID}
  {$IFDEF FPC}
  Result := FpGetpid;
  {$ELSE}
  Result := getpid;
  {$ENDIF}
{$ELSE}
  Result := 0;
{$ENDIF}
end;

{ TChaChaRandom }

constructor TChaChaRandom.Create(Rounds: TChaChaRounds);
begin
  Create(DefaultEntropySource, Rounds);
end;

constructor TChaChaRandom.Create(Entropy: TChaChaEntropyProc; Rounds: TChaChaRounds);
begin
  inherited Create;
  if not Assigned(Entropy) then
    raise EChaChaError.Create('TChaChaRandom: no entropy source. Assign ' +
      'Holon.ChaCha.Random.DefaultEntropySource or pass one to the constructor.');
  FEntropy := Entropy;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  FForkDetection := True;
  AllocateSecrets(True);
  SeedFresh;
end;

constructor TChaChaRandom.CreateDeterministic(const Seed: TChaChaSeed; Rounds: TChaChaRounds);
begin
  inherited Create;
  FDeterministic := True;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  AllocateSecrets(False);
  Move(Seed[0], FS^.Key[0], SizeOf(FS^.Key));
  FS^.Seeded := SEEDED_MARK;
end;

destructor TChaChaRandom.Destroy;
begin
  if FS <> nil then
  begin
    Wipe(FS^, SizeOf(TRandomSecrets));
{$IFDEF HOLON_CHACHA_WIPEONFORK}
    if FMapped then
      UnmapSecretsPage(FS)
    else
{$ENDIF}
      FreeMem(FS);
    FS := nil;
  end;
  inherited;
end;

procedure TChaChaRandom.AllocateSecrets(WantWipeOnFork: Boolean);
begin
  FS := nil;
  FMapped := False;
  FProtection := fpNone;
{$IFDEF HOLON_CHACHA_WIPEONFORK}
  if WantWipeOnFork then
  begin
    FS := MapSecretsPage;
    if FS <> nil then
    begin
      FMapped := True;
      if AdvisePage(FS, MADV_WIPEONFORK) then
        FProtection := fpWipeOnFork;
      AdvisePage(FS, MADV_DONTDUMP);
      LockPage(FS);
    end;
  end;
{$ENDIF}
  if FS = nil then
    FS := AllocMem(SizeOf(TRandomSecrets));
{$IFDEF HOLON_CHACHA_HAS_PID}
  if WantWipeOnFork and (FProtection = fpNone) then
    FProtection := fpProcessId;
{$ENDIF}
end;

procedure TChaChaRandom.SeedFresh;
var
  Seed: TChaChaSeed;
begin
  FEntropy(Seed, SizeOf(Seed));
  Move(Seed[0], FS^.Key[0], SizeOf(FS^.Key));
  Wipe(Seed, SizeOf(Seed));
  Wipe(FS^.Buffer, SizeOf(FS^.Buffer));
  FS^.Avail := 0;
  FS^.Seeded := SEEDED_MARK;
  FSinceReseed := 0;
  FPid := CurrentPid;
end;

procedure TChaChaRandom.InitKeyState(out State: TChaChaState);
var
  Zero: UInt64;
begin
  Zero := 0;
  ChaChaInitState(State, @FS^.Key[0], CHACHA_KEY_SIZE, @Zero, CHACHA_NONCE_SIZE_ORIGINAL, 0);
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
    Move(Block[0], FS^.Key[0], CHACHA_KEY_SIZE);
    Inc(Data, Chunk);
    Dec(Len, Chunk);
  until Len = 0;
  Wipe(Block, SizeOf(Block));
  Wipe(State, SizeOf(State));
  Wipe(FS^.Buffer, SizeOf(FS^.Buffer));
  FS^.Avail := 0;
end;

procedure TChaChaRandom.Reseed;
var
  Seed: TChaChaSeed;
begin
  if FDeterministic or not Assigned(FEntropy) then
    Exit;
  if FS^.Seeded <> SEEDED_MARK then
  begin
    SeedFresh;
    Exit;
  end;
  FEntropy(Seed, SizeOf(Seed));
  MixIntoKey(@Seed[0], SizeOf(Seed));
  Wipe(Seed, SizeOf(Seed));
  FSinceReseed := 0;
  FPid := CurrentPid;
end;

procedure TChaChaRandom.AddEntropy(const Data; Count: NativeUInt);
begin
  CheckHealth;
  if Count > 0 then
    MixIntoKey(@Data, Count);
end;

procedure TChaChaRandom.ForkCheckSlow;
begin
  if FDeterministic then
    Exit;
  case FProtection of
    fpWipeOnFork:
      // The kernel zeroed the page: we are a forked child.
      if FS^.Seeded <> SEEDED_MARK then
        SeedFresh;
    fpProcessId:
      if FForkDetection and (CurrentPid <> FPid) then
        Reseed;
  end;
  if FSinceReseed >= RANDOM_RESEED_INTERVAL then
    Reseed;
end;

procedure TChaChaRandom.CheckHealth;
begin
  // Fast path: wipe-on-fork page intact and no reseed due.
  if (FProtection = fpWipeOnFork) and (FS^.Seeded = SEEDED_MARK) and
    (FSinceReseed < RANDOM_RESEED_INTERVAL) then
    Exit;
  ForkCheckSlow;
end;

procedure TChaChaRandom.Refill;
var
  State: TChaChaState;
begin
  InitKeyState(State);
  ChaChaBlocks(State, FDoubleRounds, nil, @FS^.Buffer[0], RANDOM_BUFFER_BLOCKS);
  Wipe(State, SizeOf(State));
  Move(FS^.Buffer[0], FS^.Key[0], CHACHA_KEY_SIZE);
  Wipe(FS^.Buffer[0], CHACHA_KEY_SIZE);
  FS^.Avail := RANDOM_BUFFER_SIZE - CHACHA_KEY_SIZE;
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
  Move(Block0[0], FS^.Key[0], CHACHA_KEY_SIZE);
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
    n := NativeUInt(FS^.Avail);
    if n > 0 then
    begin
      Src := @FS^.Buffer[RANDOM_BUFFER_SIZE - FS^.Avail];
      Move(Src^, Dst^, n);
      Wipe(Src^, n);
      FS^.Avail := 0;
      Inc(Dst, n);
      Dec(Count, n);
    end;
    GenerateDirect(Dst, Count);
    Exit;
  end;

  while Count > 0 do
  begin
    if FS^.Avail = 0 then
      Refill;
    n := NativeUInt(FS^.Avail);
    if n > Count then
      n := Count;
    Src := @FS^.Buffer[RANDOM_BUFFER_SIZE - FS^.Avail];
    Move(Src^, Dst^, n);
    Wipe(Src^, n);
    Dec(FS^.Avail, Integer(n));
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
