# Generates src/SuzVpn.Client/Assets/app.ico (multi-size PNG-compressed icon) using Windows PowerShell 5.1 + System.Drawing.
# Run from the repository root:  powershell.exe -ExecutionPolicy Bypass -File scripts/generate-icon.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$outPath = Join-Path $PSScriptRoot '..\src\SuzVpn.Client\Assets\app.ico'
$outDir = Split-Path -Parent $outPath
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function New-RoundedRectPath([System.Drawing.RectangleF]$rect, [float]$radius) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $radius * 2
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-IconPng([int]$size) {
    $bmp = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $g.Clear([System.Drawing.Color]::Transparent)

    $pad = [float]($size * 0.035)
    $rect = [System.Drawing.RectangleF]::new($pad, $pad, [float]($size - 2 * $pad), [float]($size - 2 * $pad))
    $path = New-RoundedRectPath $rect ([float]($size * 0.225))

    $bg = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rect, [System.Drawing.Color]::FromArgb(255, 16, 44, 92), [System.Drawing.Color]::FromArgb(255, 6, 18, 36), 55.0)
    $g.FillPath($bg, $path)
    $bg.Dispose()

    # Glow
    $glowRect = [System.Drawing.RectangleF]::new([float]($size * 0.08), [float]($size * 0.05), [float]($size * 0.84), [float]($size * 0.84))
    $glow = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $glow.AddEllipse($glowRect)
    $glowBrush = [System.Drawing.Drawing2D.PathGradientBrush]::new($glow)
    $glowBrush.CenterColor = [System.Drawing.Color]::FromArgb(90, 21, 94, 239)
    $glowBrush.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 21, 94, 239))
    $g.FillPath($glowBrush, $glow)
    $glowBrush.Dispose(); $glow.Dispose()

    # Orbit ring (rotated)
    $state = $g.Save()
    $g.TranslateTransform([float]($size / 2), [float]($size * 0.56))
    $g.RotateTransform(-24)
    $ringPen = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(235, 56, 189, 248), [float]($size * 0.075))
    $ringPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $ringPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawEllipse($ringPen, [float](-$size * 0.36), [float](-$size * 0.21), [float]($size * 0.72), [float]($size * 0.42))
    $ringPen.Dispose()
    $g.Restore($state)

    # Star flare
    $starBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
    $sx = [float]($size * 0.78); $sy = [float]($size * 0.18); $sr = [float]($size * 0.065)
    $star = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $star.AddPolygon(@(
        [System.Drawing.PointF]::new($sx, ($sy - $sr * 1.6)),
        [System.Drawing.PointF]::new(($sx + $sr * 0.45), ($sy - $sr * 0.45)),
        [System.Drawing.PointF]::new(($sx + $sr * 1.6), $sy),
        [System.Drawing.PointF]::new(($sx + $sr * 0.45), ($sy + $sr * 0.45)),
        [System.Drawing.PointF]::new($sx, ($sy + $sr * 1.6)),
        [System.Drawing.PointF]::new(($sx - $sr * 0.45), ($sy + $sr * 0.45)),
        [System.Drawing.PointF]::new(($sx - $sr * 1.6), $sy),
        [System.Drawing.PointF]::new(($sx - $sr * 0.45), ($sy - $sr * 0.45))
    ))
    $g.FillPath($starBrush, $star)
    $star.Dispose(); $starBrush.Dispose()

    # Orbital S letter
    $fontSize = [float]($size * 0.50)
    $font = [System.Drawing.Font]::new('Segoe UI', $fontSize, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
    $sf = [System.Drawing.StringFormat]::new()
    $sf.Alignment = [System.Drawing.StringAlignment]::Center
    $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
    $textRect = [System.Drawing.RectangleF]::new(0, [float](-$size * 0.02), $size, $size)
    $g.DrawString('S', $font, [System.Drawing.Brushes]::White, $textRect, $sf)
    $font.Dispose(); $sf.Dispose()

    $ms = [System.IO.MemoryStream]::new()
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose(); $g.Dispose(); $bmp.Dispose(); $path.Dispose()
    return ,$bytes
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$images = @()
foreach ($s in $sizes) { $images += ,@($s, (New-IconPng $s)) }

$fs = [System.IO.File]::Create($outPath)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([uint16]0)            # reserved
$bw.Write([uint16]1)            # type: icon
$bw.Write([uint16]$sizes.Count) # count
$offset = 6 + 16 * $sizes.Count
foreach ($img in $images) {
    $size = [int]$img[0]; $data = [byte[]]$img[1]
    $dim = if ($size -ge 256) { 0 } else { $size }
    $bw.Write([byte]$dim)
    $bw.Write([byte]$dim)
    $bw.Write([byte]0)   # color count
    $bw.Write([byte]0)   # reserved
    $bw.Write([uint16]1) # planes
    $bw.Write([uint16]32)# bit count
    $bw.Write([uint32]$data.Length)
    $bw.Write([uint32]$offset)
    $offset += $data.Length
}
foreach ($img in $images) {
    $bw.Write([byte[]]$img[1])
}
$bw.Flush(); $bw.Dispose(); $fs.Dispose()
Write-Output "Wrote $outPath ($(Get-Item $outPath).Length bytes)"
