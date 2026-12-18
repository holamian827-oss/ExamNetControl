$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$dist = Join-Path $root "dist"

$sdkCheck = & dotnet --list-sdks 2>$null
if (-not ($sdkCheck | Select-String -Pattern "^8\.")) {
    Write-Host "未检测到 .NET 8 SDK。请先安装 .NET 8 SDK：" -ForegroundColor Red
    Write-Host "  方式 1：winget install Microsoft.DotNet.SDK.8" -ForegroundColor Yellow
    Write-Host "  方式 2：https://dotnet.microsoft.com/download/dotnet/8.0" -ForegroundColor Yellow
    exit 1
}

if (Test-Path $dist) {
    Remove-Item -Recurse -Force $dist
}
New-Item -ItemType Directory -Path $dist | Out-Null

Write-Host "正在打包学生端 (ExamNetStudent.exe)..." -ForegroundColor Cyan
& dotnet publish (Join-Path $root "src\ExamNet.Student\ExamNet.Student.csproj") `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=None -p:DebugSymbols=false `
    -o (Join-Path $dist "student-tmp")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "正在打包教师端 (ExamNetTeacher.exe)..." -ForegroundColor Cyan
& dotnet publish (Join-Path $root "src\ExamNet.Teacher\ExamNet.Teacher.csproj") `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=None -p:DebugSymbols=false `
    -o (Join-Path $dist "teacher-tmp")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Copy-Item (Join-Path $dist "student-tmp\ExamNetStudent.exe") (Join-Path $dist "ExamNetStudent.exe")
Copy-Item (Join-Path $dist "teacher-tmp\ExamNetTeacher.exe") (Join-Path $dist "ExamNetTeacher.exe")
Remove-Item -Recurse -Force (Join-Path $dist "student-tmp"), (Join-Path $dist "teacher-tmp")

Write-Host ""
Write-Host "打包完成！产物位于：$dist" -ForegroundColor Green
Get-ChildItem $dist | Format-Table Name, @{Name="Size(MB)";Expression={[math]::Round($_.Length/1MB,2)}} -AutoSize
