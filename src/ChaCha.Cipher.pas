unit ChaCha.Cipher;

{ ChaChaPascal - ChaCha stream cipher as a class with interface support.

  Three nonce layouts are supported:
    cvOriginal  DJB's original: 64-bit nonce, 64-bit block counter.
                Accepts 128- or 256-bit keys.
    cvIETF      RFC 8439: 96-bit nonce, 32-bit block counter
                (at most 256 GiB of keystream per key/nonce pair).
    cvXChaCha   XChaCha: 192-bit nonce; HChaCha derives a subkey from the
                key and the first 16 nonce bytes, then the remaining 8 bytes
                drive the original layout with a 64-bit counter. Random
                nonces are safe with this variant.

  ChaCha on its own provides confidentiality only; anyone can flip
  ciphertext bits undetected. Use ChaCha.AEAD unless you authenticate the
  data some other way. }

{$I ChaCha.inc}

interface

uses
  SysUtils, ChaCha.Core;

type
  TChaChaVariant = (cvOriginal, cvIETF, cvXChaCha);

  IChaChaCipher = interface
    ['{4636894B-1E73-4DBB-A11C-6C336C65EDC0}']
    function GetVariant: TChaChaVariant;
    function GetRounds: TChaChaRounds;
    function GetPosition: UInt64;
    procedure SetPosition(const Value: UInt64);
    function GetBlockCounter: UInt64;

    { Seek to byte Offset (0..63) of block Block. Unlike Position this reaches
      the whole 64-bit counter space of the original/XChaCha layouts. }
    procedure Seek(Block: UInt64; Offset: Integer = 0);

    { Select a new nonce for the same key and seek to Counter * 64. }
    procedure SetNonce(const Nonce; NonceLen: Integer; Counter: UInt64 = 0); overload;
    procedure SetNonce(const Nonce: TBytes; Counter: UInt64 = 0); overload;

    { Output := Input xor keystream. Encrypt and decrypt are the same
      operation; Input and Output may be the same buffer. }
    procedure Process(const Input; var Output; Count: NativeUInt); overload;
    function Process(const Data: TBytes): TBytes; overload;
    procedure Encrypt(const Input; var Output; Count: NativeUInt); overload;
    function Encrypt(const Data: TBytes): TBytes; overload;
    procedure Decrypt(const Input; var Output; Count: NativeUInt); overload;
    function Decrypt(const Data: TBytes): TBytes; overload;

    { Raw keystream. }
    procedure Keystream(var Output; Count: NativeUInt); overload;
    function Keystream(Count: NativeUInt): TBytes; overload;

    { Wipe all key material. The instance is unusable afterwards. }
    procedure Burn;

    property Variant: TChaChaVariant read GetVariant;
    property Rounds: TChaChaRounds read GetRounds;
    { Absolute byte offset in the keystream. Writable (seek). Wraps modulo
      2^64 for block counters >= 2^58; use Seek/BlockCounter there. }
    property Position: UInt64 read GetPosition write SetPosition;
    { Block holding the next keystream byte. }
    property BlockCounter: UInt64 read GetBlockCounter;
  end;

  TChaChaCipher = class(TInterfacedObject, IChaChaCipher)
  private
    FVariant: TChaChaVariant;
    FRounds: TChaChaRounds;
    FDoubleRounds: Integer;
    FKey: TChaChaKey;
    FKeyLen: Integer;
    FBase: TChaChaState;        // state for block 0 of the current nonce
    FState: TChaChaState;       // scratch state passed to the kernel
    FBlock: UInt64;             // index of the next block to generate
    FMaxBlocks: UInt64;         // blocks available per nonce (0 = 2^64)
    FKS: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
    FKSPos: Integer;            // next unused byte in FKS; 64 = empty
    FKeyed: Boolean;
    procedure CheckKeyed;
    procedure CheckAvailable(Bytes: NativeUInt);
    procedure PrepareState;
    procedure Run(Src, Dst: PByte; Count: NativeUInt);
  public
    { Key: 32 bytes (16 also accepted for cvOriginal).
      Nonce: 8 (cvOriginal), 12 (cvIETF) or 24 (cvXChaCha) bytes.
      Counter: initial block counter; the stream starts at Counter * 64. }
    constructor Create(Variant: TChaChaVariant; const Key: TBytes; const Nonce: TBytes;
      Counter: UInt64 = 0; Rounds: TChaChaRounds = crChaCha20); overload;
    constructor Create(Variant: TChaChaVariant; const Key; KeyLen: Integer;
      const Nonce; NonceLen: Integer; Counter: UInt64 = 0;
      Rounds: TChaChaRounds = crChaCha20); overload;
    destructor Destroy; override;

    class function NonceSize(Variant: TChaChaVariant): Integer;

    function GetVariant: TChaChaVariant;
    function GetRounds: TChaChaRounds;
    function GetPosition: UInt64;
    procedure SetPosition(const Value: UInt64);
    function GetBlockCounter: UInt64;
    procedure Seek(Block: UInt64; Offset: Integer = 0);

    procedure SetNonce(const Nonce; NonceLen: Integer; Counter: UInt64 = 0); overload;
    procedure SetNonce(const Nonce: TBytes; Counter: UInt64 = 0); overload;

    procedure Process(const Input; var Output; Count: NativeUInt); overload;
    function Process(const Data: TBytes): TBytes; overload;
    procedure Encrypt(const Input; var Output; Count: NativeUInt); overload;
    function Encrypt(const Data: TBytes): TBytes; overload;
    procedure Decrypt(const Input; var Output; Count: NativeUInt); overload;
    function Decrypt(const Data: TBytes): TBytes; overload;
    procedure Keystream(var Output; Count: NativeUInt); overload;
    function Keystream(Count: NativeUInt): TBytes; overload;
    procedure Burn;

    property Variant: TChaChaVariant read GetVariant;
    property Rounds: TChaChaRounds read GetRounds;
    property Position: UInt64 read GetPosition write SetPosition;
    property BlockCounter: UInt64 read GetBlockCounter;
  end;

{ Convenience factory returning the interface. }
function NewChaCha(Variant: TChaChaVariant; const Key, Nonce: TBytes;
  Counter: UInt64 = 0; Rounds: TChaChaRounds = crChaCha20): IChaChaCipher;

implementation

function NewChaCha(Variant: TChaChaVariant; const Key, Nonce: TBytes;
  Counter: UInt64; Rounds: TChaChaRounds): IChaChaCipher;
begin
  Result := TChaChaCipher.Create(Variant, Key, Nonce, Counter, Rounds);
end;

{ TChaChaCipher }

constructor TChaChaCipher.Create(Variant: TChaChaVariant; const Key: TBytes;
  const Nonce: TBytes; Counter: UInt64; Rounds: TChaChaRounds);
var
  KeyPtr, NoncePtr: PByte;
begin
  KeyPtr := nil;
  NoncePtr := nil;
  if Length(Key) > 0 then
    KeyPtr := @Key[0];
  if Length(Nonce) > 0 then
    NoncePtr := @Nonce[0];
  Create(Variant, KeyPtr^, Length(Key), NoncePtr^, Length(Nonce), Counter, Rounds);
end;

constructor TChaChaCipher.Create(Variant: TChaChaVariant; const Key; KeyLen: Integer;
  const Nonce; NonceLen: Integer; Counter: UInt64; Rounds: TChaChaRounds);
begin
  inherited Create;
  FVariant := Variant;
  FRounds := Rounds;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  if not ((KeyLen = CHACHA_KEY_SIZE) or
    ((KeyLen = CHACHA_KEY_SIZE_128) and (Variant = cvOriginal))) then
    raise EChaChaError.CreateFmt('Invalid ChaCha key length %d', [KeyLen]);
  Move(Key, FKey[0], KeyLen);
  FKeyLen := KeyLen;
  FKeyed := True;
  SetNonce(Nonce, NonceLen, Counter);
end;

destructor TChaChaCipher.Destroy;
begin
  Burn;
  inherited;
end;

class function TChaChaCipher.NonceSize(Variant: TChaChaVariant): Integer;
begin
  case Variant of
    cvOriginal: Result := CHACHA_NONCE_SIZE_ORIGINAL;
    cvIETF: Result := CHACHA_NONCE_SIZE_IETF;
  else
    Result := CHACHA_NONCE_SIZE_X;
  end;
end;

procedure TChaChaCipher.Burn;
begin
  ChaCha.Core.Burn(FKey, SizeOf(FKey));
  ChaCha.Core.Burn(FBase, SizeOf(FBase));
  ChaCha.Core.Burn(FState, SizeOf(FState));
  ChaCha.Core.Burn(FKS, SizeOf(FKS));
  FKSPos := CHACHA_BLOCK_SIZE;
  FKeyed := False;
end;

procedure TChaChaCipher.CheckKeyed;
begin
  if not FKeyed then
    raise EChaChaError.Create('ChaCha cipher has been burned');
end;

function TChaChaCipher.GetVariant: TChaChaVariant;
begin
  Result := FVariant;
end;

function TChaChaCipher.GetRounds: TChaChaRounds;
begin
  Result := FRounds;
end;

procedure TChaChaCipher.SetNonce(const Nonce; NonceLen: Integer; Counter: UInt64);
var
  SubKey: TChaChaKey;
begin
  CheckKeyed;
  if NonceLen <> NonceSize(FVariant) then
    raise EChaChaError.CreateFmt('Nonce must be %d bytes for this ChaCha variant, got %d',
      [NonceSize(FVariant), NonceLen]);
  case FVariant of
    cvOriginal:
      begin
        ChaChaInitState(FBase, @FKey[0], FKeyLen, @Nonce, NonceLen, 0);
        FMaxBlocks := 0;
      end;
    cvIETF:
      begin
        ChaChaInitState(FBase, @FKey[0], FKeyLen, @Nonce, NonceLen, 0);
        FMaxBlocks := UInt64(1) shl 32;
      end;
    cvXChaCha:
      begin
        HChaCha(@FKey[0], @Nonce, FDoubleRounds, @SubKey[0]);
        ChaChaInitState(FBase, @SubKey[0], CHACHA_KEY_SIZE, PByte(@Nonce) + HCHACHA_NONCE_SIZE,
          CHACHA_NONCE_SIZE_ORIGINAL, 0);
        ChaCha.Core.Burn(SubKey, SizeOf(SubKey));
        FMaxBlocks := 0;
      end;
  end;
  if (FMaxBlocks <> 0) and (Counter >= FMaxBlocks) then
    raise EChaChaCounterOverflow.Create('Initial counter exceeds the 32-bit IETF counter');
  FBlock := Counter;
  FKSPos := CHACHA_BLOCK_SIZE;
end;

procedure TChaChaCipher.SetNonce(const Nonce: TBytes; Counter: UInt64);
begin
  if Length(Nonce) = 0 then
    raise EChaChaError.Create('Empty nonce');
  SetNonce(Nonce[0], Length(Nonce), Counter);
end;

function TChaChaCipher.GetPosition: UInt64;
begin
  if FKSPos < CHACHA_BLOCK_SIZE then
    Result := (FBlock - 1) * CHACHA_BLOCK_SIZE + UInt64(FKSPos)
  else
    Result := FBlock * CHACHA_BLOCK_SIZE;
end;

function TChaChaCipher.GetBlockCounter: UInt64;
begin
  if FKSPos < CHACHA_BLOCK_SIZE then
    Result := FBlock - 1
  else
    Result := FBlock;
end;

procedure TChaChaCipher.SetPosition(const Value: UInt64);
begin
  Seek(Value shr 6, Integer(Value and (CHACHA_BLOCK_SIZE - 1)));
end;

procedure TChaChaCipher.Seek(Block: UInt64; Offset: Integer);
begin
  CheckKeyed;
  if (Offset < 0) or (Offset >= CHACHA_BLOCK_SIZE) then
    raise EChaChaError.Create('Seek offset must be 0..63');
  if FMaxBlocks <> 0 then
    if (Block > FMaxBlocks) or ((Block = FMaxBlocks) and (Offset > 0)) then
      raise EChaChaCounterOverflow.Create('Position beyond the end of the IETF keystream');
  FBlock := Block;
  FKSPos := CHACHA_BLOCK_SIZE;
  if Offset > 0 then
  begin
    PrepareState;
    ChaChaBlocks(FState, FDoubleRounds, nil, @FKS[0], 1);
    Inc(FBlock);
    FKSPos := Offset;
  end;
end;

procedure TChaChaCipher.PrepareState;
begin
  FState := FBase;
  FState[12] := Cardinal(FBlock);
  if FVariant <> cvIETF then
    FState[13] := Cardinal(FBlock shr 32);
end;

procedure TChaChaCipher.CheckAvailable(Bytes: NativeUInt);
var
  Buffered, Needed: UInt64;
begin
  if FMaxBlocks = 0 then
    Exit;
  Buffered := CHACHA_BLOCK_SIZE - FKSPos;
  if Bytes <= Buffered then
    Exit;
  Needed := (UInt64(Bytes) - Buffered + CHACHA_BLOCK_SIZE - 1) div CHACHA_BLOCK_SIZE;
  if Needed > FMaxBlocks - FBlock then
    raise EChaChaCounterOverflow.Create('Request exceeds the 32-bit IETF block counter');
end;

procedure TChaChaCipher.Run(Src, Dst: PByte; Count: NativeUInt);
var
  Full: NativeUInt;
begin
  CheckKeyed;
  if Count = 0 then
    Exit;
  CheckAvailable(Count);

  // 1. leftover keystream from a previous partial block
  while (Count > 0) and (FKSPos < CHACHA_BLOCK_SIZE) do
  begin
    if Src <> nil then
    begin
      Dst^ := Src^ xor FKS[FKSPos];
      Inc(Src);
    end
    else
      Dst^ := FKS[FKSPos];
    Inc(Dst);
    Inc(FKSPos);
    Dec(Count);
  end;
  if Count = 0 then
    Exit;

  // 2. whole blocks straight through the kernel
  Full := Count div CHACHA_BLOCK_SIZE;
  if Full > 0 then
  begin
    PrepareState;
    ChaChaBlocks(FState, FDoubleRounds, Src, Dst, Full);
    Inc(FBlock, Full);
    if Src <> nil then
      Inc(Src, Full * CHACHA_BLOCK_SIZE);
    Inc(Dst, Full * CHACHA_BLOCK_SIZE);
    Dec(Count, Full * CHACHA_BLOCK_SIZE);
  end;

  // 3. trailing partial block, remainder kept for the next call
  if Count > 0 then
  begin
    PrepareState;
    ChaChaBlocks(FState, FDoubleRounds, nil, @FKS[0], 1);
    Inc(FBlock);
    FKSPos := 0;
    while Count > 0 do
    begin
      if Src <> nil then
      begin
        Dst^ := Src^ xor FKS[FKSPos];
        Inc(Src);
      end
      else
        Dst^ := FKS[FKSPos];
      Inc(Dst);
      Inc(FKSPos);
      Dec(Count);
    end;
  end;
end;

procedure TChaChaCipher.Process(const Input; var Output; Count: NativeUInt);
begin
  Run(@Input, @Output, Count);
end;

function TChaChaCipher.Process(const Data: TBytes): TBytes;
begin
  CheckKeyed;
  CheckAvailable(Length(Data));
  SetLength(Result, Length(Data));
  if Length(Data) > 0 then
    Run(@Data[0], @Result[0], Length(Data));
end;

procedure TChaChaCipher.Encrypt(const Input; var Output; Count: NativeUInt);
begin
  Run(@Input, @Output, Count);
end;

function TChaChaCipher.Encrypt(const Data: TBytes): TBytes;
begin
  Result := Process(Data);
end;

procedure TChaChaCipher.Decrypt(const Input; var Output; Count: NativeUInt);
begin
  Run(@Input, @Output, Count);
end;

function TChaChaCipher.Decrypt(const Data: TBytes): TBytes;
begin
  Result := Process(Data);
end;

procedure TChaChaCipher.Keystream(var Output; Count: NativeUInt);
begin
  Run(nil, @Output, Count);
end;

function TChaChaCipher.Keystream(Count: NativeUInt): TBytes;
begin
  CheckKeyed;
  CheckAvailable(Count);
  SetLength(Result, Count);
  if Count > 0 then
    Run(nil, @Result[0], Count);
end;

end.
