$ErrorActionPreference = "Stop"
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -property installationPath
if (-not $vsPath) { throw "Visual Studio not found" }

$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }

Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory -Force -Path out | Out-Null
    $cmd = "`"$vcvars`" >nul && " +
           "cl /nologo /std:c++20 /O1 /GS- /GR- /EHs-c- /W4 /Foout\ /LD rblx_pic_stub.cpp /link /NODEFAULTLIB /ENTRY:StubEntry /NOIMPLIB /MERGE:.stub=.text /MERGE:.rdata=.text /SECTION:.text,ERW /OPT:REF /OPT:ICF /OUT:out\rblx_pic_stub.dll && " +
           "cl /nologo /std:c++20 /O2 /W4 /EHsc /Foout\ /LD rblx_fault_agent.cpp /link /OUT:out\rblx_fault_agent.dll && " +
           "cl /nologo /std:c++20 /O2 /W4 /EHsc /Foout\ rblx_dumper.cpp /link /OUT:out\rblx_dumper.exe"
    cmd.exe /c $cmd
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
