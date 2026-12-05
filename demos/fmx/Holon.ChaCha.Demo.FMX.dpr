program Holon.ChaCha.Demo.FMX;

uses
  System.StartUpCopy,
  FMX.Forms,
  ChaCha.Demo.FMX.Main in 'ChaCha.Demo.FMX.Main.pas' {Form2};

{$R *.res}

begin
  Application.Initialize;
  Application.CreateForm(TForm2, Form2);
  Application.Run;
end.
