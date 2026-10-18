unit ChaCha.AEAD;

{ ChaChaPascal - authenticated encryption.

    aeChaCha20Poly1305   RFC 8439 section 2.8 (12-byte nonce).
    aeXChaCha20Poly1305  draft-irtf-cfrg-xchacha (24-byte nonce, safe to
                         generate at random).

  Decryption verifies the tag over the ciphertext before decrypting anything,
  so no unauthenticated plaintext is ever written to the output buffer.

  The round count is selectable for experimentation, but only the default
  (20 rounds) interoperates with other implementations. }

{$I ChaCha.inc}

interface

uses
  SysUtils, ChaCha.Core, ChaCha.Poly1305;

const
  AEAD_KEY_SIZE = CHACHA_KEY_SIZE;
  AEAD_TAG_SIZE = POLY1305_TAG_SIZE;

type
  TAEADVariant = (aeChaCha20Poly1305, aeXChaCha20Poly1305);

  IChaChaAEAD = interface
    ['{B828E3AC-D476-4AE6-ABCA-367AC5A70FAA}']
    function GetVariant: TAEADVariant;
    function GetNonceSize: Integer;

    { Detached mode. Src and Dst may be the same buffer. AAD may be nil
      when AADLen = 0. }
    procedure EncryptDetached(Nonce: PByte; NonceLen: Integer; AAD: PByte; AADLen: NativeUInt;
      Src, Dst: PByte; Len: NativeUInt; out Tag: TPoly1305Tag);
    { Returns False (and leaves Dst untouched) if authentication fails. }
    function DecryptDetached(Nonce: PByte; NonceLen: Integer; AAD: PByte; AADLen: NativeUInt;
      Src, Dst: PByte; Len: NativeUInt; const Tag: TPoly1305Tag): Boolean;

    { Combined mode: Seal returns ciphertext || tag. }
    function Seal(const Nonce, Plaintext: TBytes): TBytes; overload;
    function Seal(const Nonce, Plaintext, AAD: TBytes): TBytes; overload;
    function Open(const Nonce, Sealed: TBytes; out Plaintext: TBytes): Boolean; overload;
    function Open(const Nonce, Sealed, AAD: TBytes; out Plaintext: TBytes): Boolean; overload;

    procedure Burn;

    property Variant: TAEADVariant read GetVariant;
    property NonceSize: Integer read GetNonceSize;
  end;

  TChaChaAEAD = class(TInterfacedObject, IChaChaAEAD)
  private
    FVariant: TAEADVariant;
    FRounds: TChaChaRounds;
    FDoubleRounds: Integer;
    FKey: TChaChaKey;
    FKeyed: Boolean;
    procedure Setup(Nonce: PByte; NonceLen: Integer; out State: TChaChaState;
      out Mac: TPoly1305State);
    procedure ComputeTag(var Mac: TPoly1305State; AAD: PByte; AADLen: NativeUInt;
      CipherText: PByte; Len: NativeUInt; out Tag: TPoly1305Tag);
  public
    constructor Create(Variant: TAEADVariant; const Key: TBytes;
      Rounds: TChaChaRounds = crChaCha20); overload;
    constructor Create(Variant: TAEADVariant; const Key: TChaChaKey;
      Rounds: TChaChaRounds = crChaCha20); overload;
    destructor Destroy; override;

    class function NonceSizeOf(Variant: TAEADVariant): Integer;

    function GetVariant: TAEADVariant;
    function GetNonceSize: Integer;
    procedure EncryptDetached(Nonce: PByte; NonceLen: Integer; AAD: PByte; AADLen: NativeUInt;
      Src, Dst: PByte; Len: NativeUInt; out Tag: TPoly1305Tag);
    function DecryptDetached(Nonce: PByte; NonceLen: Integer; AAD: PByte; AADLen: NativeUInt;
      Src, Dst: PByte; Len: NativeUInt; const Tag: TPoly1305Tag): Boolean;
    function Seal(const Nonce, Plaintext: TBytes): TBytes; overload;
    function Seal(const Nonce, Plaintext, AAD: TBytes): TBytes; overload;
    function Open(const Nonce, Sealed: TBytes; out Plaintext: TBytes): Boolean; overload;
    function Open(const Nonce, Sealed, AAD: TBytes; out Plaintext: TBytes): Boolean; overload;
    procedure Burn;

    property Variant: TAEADVariant read GetVariant;
    property NonceSize: Integer read GetNonceSize;
  end;

function NewChaCha20Poly1305(const Key: TBytes): IChaChaAEAD;
function NewXChaCha20Poly1305(const Key: TBytes): IChaChaAEAD;

implementation

const
  // RFC 8439: at most 2^32 - 1 blocks of 64 bytes after the Poly1305 key block.
  MAX_IETF_MESSAGE = (UInt64(1) shl 32 - 1) * CHACHA_BLOCK_SIZE;

var
  ZeroPad: array[0..15] of Byte;

function BytesPtr(const B: TBytes): PByte; inline;
begin
  if Length(B) > 0 then
    Result := @B[0]
  else
    Result := nil;
end;

function NewChaCha20Poly1305(const Key: TBytes): IChaChaAEAD;
begin
  Result := TChaChaAEAD.Create(aeChaCha20Poly1305, Key);
end;

function NewXChaCha20Poly1305(const Key: TBytes): IChaChaAEAD;
begin
  Result := TChaChaAEAD.Create(aeXChaCha20Poly1305, Key);
end;

{ TChaChaAEAD }

constructor TChaChaAEAD.Create(Variant: TAEADVariant; const Key: TBytes; Rounds: TChaChaRounds);
var
  K: TChaChaKey;
begin
  if Length(Key) <> AEAD_KEY_SIZE then
    raise EChaChaError.CreateFmt('AEAD key must be %d bytes, got %d', [AEAD_KEY_SIZE, Length(Key)]);
  Move(Key[0], K[0], AEAD_KEY_SIZE);
  Create(Variant, K, Rounds);
  ChaCha.Core.Burn(K, SizeOf(K));
end;

constructor TChaChaAEAD.Create(Variant: TAEADVariant; const Key: TChaChaKey; Rounds: TChaChaRounds);
begin
  inherited Create;
  FVariant := Variant;
  FRounds := Rounds;
  FDoubleRounds := ChaChaDoubleRounds(Rounds);
  FKey := Key;
  FKeyed := True;
end;

destructor TChaChaAEAD.Destroy;
begin
  Burn;
  inherited;
end;

class function TChaChaAEAD.NonceSizeOf(Variant: TAEADVariant): Integer;
begin
  if Variant = aeChaCha20Poly1305 then
    Result := CHACHA_NONCE_SIZE_IETF
  else
    Result := CHACHA_NONCE_SIZE_X;
end;

function TChaChaAEAD.GetVariant: TAEADVariant;
begin
  Result := FVariant;
end;

function TChaChaAEAD.GetNonceSize: Integer;
begin
  Result := NonceSizeOf(FVariant);
end;

procedure TChaChaAEAD.Burn;
begin
  ChaCha.Core.Burn(FKey, SizeOf(FKey));
  FKeyed := False;
end;

procedure TChaChaAEAD.Setup(Nonce: PByte; NonceLen: Integer; out State: TChaChaState;
  out Mac: TPoly1305State);
var
  SubKey: TChaChaKey;
  Nonce12: array[0..CHACHA_NONCE_SIZE_IETF - 1] of Byte;
  Block0: array[0..CHACHA_BLOCK_SIZE - 1] of Byte;
begin
  if not FKeyed then
    raise EChaChaError.Create('AEAD instance has been burned');
  if (NonceLen <> GetNonceSize) or (Nonce = nil) then
    raise EChaChaError.CreateFmt('AEAD nonce must be %d bytes, got %d', [GetNonceSize, NonceLen]);

  if FVariant = aeChaCha20Poly1305 then
    ChaChaInitState(State, @FKey[0], CHACHA_KEY_SIZE, Nonce, CHACHA_NONCE_SIZE_IETF, 0)
  else
  begin
    HChaCha(@FKey[0], Nonce, FDoubleRounds, @SubKey[0]);
    FillChar(Nonce12, 4, 0);
    Move(Nonce[HCHACHA_NONCE_SIZE], Nonce12[4], 8);
    ChaChaInitState(State, @SubKey[0], CHACHA_KEY_SIZE, @Nonce12[0], CHACHA_NONCE_SIZE_IETF, 0);
    ChaCha.Core.Burn(SubKey, SizeOf(SubKey));
  end;

  // Block 0 yields the one-time Poly1305 key; State is left at counter 1.
  ChaChaBlocks(State, FDoubleRounds, nil, @Block0[0], 1);
  Poly1305Init(Mac, @Block0[0]);
  ChaCha.Core.Burn(Block0, SizeOf(Block0));
end;

procedure TChaChaAEAD.ComputeTag(var Mac: TPoly1305State; AAD: PByte; AADLen: NativeUInt;
  CipherText: PByte; Len: NativeUInt; out Tag: TPoly1305Tag);
var
  Lengths: array[0..15] of Byte;
  A, C: UInt64;
  i: Integer;
begin
  if AADLen > 0 then
  begin
    Poly1305Update(Mac, AAD, AADLen);
    if AADLen mod 16 <> 0 then
      Poly1305Update(Mac, @ZeroPad[0], 16 - AADLen mod 16);
  end;
  if Len > 0 then
  begin
    Poly1305Update(Mac, CipherText, Len);
    if Len mod 16 <> 0 then
      Poly1305Update(Mac, @ZeroPad[0], 16 - Len mod 16);
  end;
  A := AADLen;
  C := Len;
  for i := 0 to 7 do
  begin
    Lengths[i] := Byte(A shr (8 * i));
    Lengths[8 + i] := Byte(C shr (8 * i));
  end;
  Poly1305Update(Mac, @Lengths[0], 16);
  Poly1305Final(Mac, @Tag[0]);
end;

procedure TChaChaAEAD.EncryptDetached(Nonce: PByte; NonceLen: Integer; AAD: PByte;
  AADLen: NativeUInt; Src, Dst: PByte; Len: NativeUInt; out Tag: TPoly1305Tag);
var
  State: TChaChaState;
  Mac: TPoly1305State;
begin
  if UInt64(Len) > MAX_IETF_MESSAGE then
    raise EChaChaCounterOverflow.Create('AEAD message too long');
  Setup(Nonce, NonceLen, State, Mac);
  if Len > 0 then
    ChaChaXorStream(State, FDoubleRounds, Src, Dst, Len);
  ComputeTag(Mac, AAD, AADLen, Dst, Len, Tag);
  ChaCha.Core.Burn(State, SizeOf(State));
end;

function TChaChaAEAD.DecryptDetached(Nonce: PByte; NonceLen: Integer; AAD: PByte;
  AADLen: NativeUInt; Src, Dst: PByte; Len: NativeUInt; const Tag: TPoly1305Tag): Boolean;
var
  State: TChaChaState;
  Mac: TPoly1305State;
  Expected: TPoly1305Tag;
begin
  if UInt64(Len) > MAX_IETF_MESSAGE then
    Exit(False);
  Setup(Nonce, NonceLen, State, Mac);
  ComputeTag(Mac, AAD, AADLen, Src, Len, Expected);
  Result := ConstantTimeEqual(@Expected[0], @Tag[0], AEAD_TAG_SIZE);
  if Result and (Len > 0) then
    ChaChaXorStream(State, FDoubleRounds, Src, Dst, Len);
  ChaCha.Core.Burn(State, SizeOf(State));
  ChaCha.Core.Burn(Expected, SizeOf(Expected));
end;

function TChaChaAEAD.Seal(const Nonce, Plaintext: TBytes): TBytes;
begin
  Result := Seal(Nonce, Plaintext, nil);
end;

function TChaChaAEAD.Seal(const Nonce, Plaintext, AAD: TBytes): TBytes;
var
  Tag: TPoly1305Tag;
  Len: Integer;
begin
  Len := Length(Plaintext);
  SetLength(Result, Len + AEAD_TAG_SIZE);
  EncryptDetached(BytesPtr(Nonce), Length(Nonce), BytesPtr(AAD), Length(AAD),
    BytesPtr(Plaintext), @Result[0], Len, Tag);
  Move(Tag[0], Result[Len], AEAD_TAG_SIZE);
end;

function TChaChaAEAD.Open(const Nonce, Sealed: TBytes; out Plaintext: TBytes): Boolean;
begin
  Result := Open(Nonce, Sealed, nil, Plaintext);
end;

function TChaChaAEAD.Open(const Nonce, Sealed, AAD: TBytes; out Plaintext: TBytes): Boolean;
var
  Tag: TPoly1305Tag;
  Len: Integer;
begin
  Plaintext := nil;
  Len := Length(Sealed) - AEAD_TAG_SIZE;
  if Len < 0 then
    Exit(False);
  Move(Sealed[Len], Tag[0], AEAD_TAG_SIZE);
  SetLength(Plaintext, Len);
  Result := DecryptDetached(BytesPtr(Nonce), Length(Nonce), BytesPtr(AAD), Length(AAD),
    BytesPtr(Sealed), BytesPtr(Plaintext), Len, Tag);
  if not Result then
    Plaintext := nil;
end;

end.
