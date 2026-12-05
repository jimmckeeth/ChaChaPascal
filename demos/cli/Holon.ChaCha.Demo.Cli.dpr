program Holon.ChaCha.Demo.Cli;

{$APPTYPE CONSOLE}

{$R *.res}

uses
  System.SysUtils,
  Holon.ChaCha,
  Holon.ChaCha.Random,
  Holon.ChaCha.Cipher,
  Holon.ChaCha.AEAD,
  Holon.Poly1305;

var
  ChaCha: TChaChaRandom
begin
  try

  except
    on E: Exception do
      Writeln(E.ClassName, ': ', E.Message);
  end;
end.
