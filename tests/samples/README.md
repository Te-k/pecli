# Test samples

Small, legitimate PE files redistributed under their original open source
licenses and used as test fixtures.

| File | Origin | License | Why |
|------|--------|---------|-----|
| `cli-32.exe` | `setuptools/cli-32.exe` from the [setuptools](https://pypi.org/project/setuptools/) 75.0.0 wheel | MIT | PE32 x86, Rich header, manifest resource |
| `t64.exe` | `distlib/t64.exe` from the [distlib](https://pypi.org/project/distlib/) 0.3.9 wheel | PSF-2.0 | PE32+ x64, CodeView debug info, icons, version info |
| `System.ValueTuple.dll` | `lib/net47/System.ValueTuple.dll` from the [System.ValueTuple](https://www.nuget.org/packages/System.ValueTuple/4.5.0) 4.5.0 NuGet package | MIT (.NET Foundation) | .NET assembly, Authenticode signature, overlay |
| `markupsafe_speedups.pyd` | `markupsafe/_speedups.cp313-win_amd64.pyd` from the [MarkupSafe](https://pypi.org/project/MarkupSafe/) 3.0.2 `cp313-win_amd64` wheel | BSD-3-Clause | PE32+ DLL with exports |
