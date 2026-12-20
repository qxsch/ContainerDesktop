<#
  Renders the MSI installer artwork from the app logo, in the sizes WiX expects:
    dialog.bmp  493 x 312  welcome and finish pages (art on the left, text area on the right)
    banner.bmp  493 x 58   top banner of the other pages (text on the left, logo on the right)
  Run it again after changing the logo or the brand colours:
    powershell -NoProfile -File src-tauri\installer\make-art.ps1
#>
param([string] $OutDir = $PSScriptRoot)

Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'

$cyan = [System.Drawing.ColorTranslator]::FromHtml('#22d3ee')
$violet = [System.Drawing.ColorTranslator]::FromHtml('#7c5cff')
$ink = [System.Drawing.ColorTranslator]::FromHtml('#0b1020')

function New-Canvas([int] $w, [int] $h) {
  $bmp = New-Object System.Drawing.Bitmap $w, $h, ([System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'
  $g.InterpolationMode = 'HighQualityBicubic'
  $g.PixelOffsetMode = 'HighQuality'
  $g.TextRenderingHint = 'AntiAliasGridFit'
  $g.Clear([System.Drawing.Color]::White)
  return $bmp, $g
}

function Get-RoundedRect([float] $x, [float] $y, [float] $w, [float] $h, [float] $r) {
  $p = New-Object System.Drawing.Drawing2D.GraphicsPath
  $d = $r * 2
  $p.AddArc($x, $y, $d, $d, 180, 90)
  $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
  $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
  $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
  $p.CloseFigure()
  return $p
}

# The cube from ui/assets/logo.svg (viewBox 1024), centred on ($cx, $cy) and $size pixels wide.
function Draw-Cube($g, [float] $cx, [float] $cy, [float] $size) {
  $s = $size / 580.0
  $pt = { param($x, $y) New-Object System.Drawing.PointF (($cx + ($x - 512) * $s), ($cy + ($y - 512) * $s)) }
  $faces = @(
    @{ Points = @((& $pt 512 176), (& $pt 802 344), (& $pt 512 512), (& $pt 222 344)); Alpha = 247 },
    @{ Points = @((& $pt 222 344), (& $pt 512 512), (& $pt 512 848), (& $pt 222 680)); Alpha = 163 },
    @{ Points = @((& $pt 802 344), (& $pt 512 512), (& $pt 512 848), (& $pt 802 680)); Alpha = 92 }
  )
  $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(56, $ink)), ([Math]::Max(1.0, 12 * $s))
  $pen.LineJoin = 'Round'
  foreach ($f in $faces) {
    $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb($f.Alpha, 255, 255, 255))
    $g.FillPolygon($brush, [System.Drawing.PointF[]] $f.Points)
    $g.DrawPolygon($pen, [System.Drawing.PointF[]] $f.Points)
    $brush.Dispose()
  }
  $pen.Dispose()
}

function Fill-Glow($g, [float] $cx, [float] $cy, [float] $r, [int] $alpha) {
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  $path.AddEllipse($cx - $r, $cy - $r, $r * 2, $r * 2)
  $brush = New-Object System.Drawing.Drawing2D.PathGradientBrush $path
  $brush.CenterColor = [System.Drawing.Color]::FromArgb($alpha, 255, 255, 255)
  $brush.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 255, 255, 255))
  $g.FillPath($brush, $path)
  $brush.Dispose(); $path.Dispose()
}

function Save-Bmp($bmp, [string] $name) {
  $path = Join-Path $OutDir $name
  $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Bmp)
  Write-Host "wrote $path ($($bmp.Width)x$($bmp.Height))"
}

# ----- dialog.bmp: brand panel on the left, the dialog text sits on white to the right -----
$bmp, $g = New-Canvas 493 312
$panelW = 164
$panel = New-Object System.Drawing.Rectangle 0, 0, $panelW, 312
$grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush $panel, $cyan, $violet, 62.0
$g.FillRectangle($grad, $panel)
$g.SetClip($panel)
Fill-Glow $g 30 40 120 70
Fill-Glow $g 150 300 140 46
$ring = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(34, 255, 255, 255)), 1.5
$g.DrawEllipse($ring, -60, 150, 260, 260)
$g.DrawEllipse($ring, 40, -120, 220, 220)
$g.ResetClip()
Draw-Cube $g ($panelW / 2) 122 96

$fmt = New-Object System.Drawing.StringFormat
$fmt.Alignment = 'Center'
$title = New-Object System.Drawing.Font 'Segoe UI Semibold', 11.5, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Point)
$small = New-Object System.Drawing.Font 'Segoe UI', 7.5, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Point)
$white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
$soft = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(215, 255, 255, 255))
$g.DrawString('Container Desktop', $title, $white, (New-Object System.Drawing.RectangleF 0, 196, $panelW, 24), $fmt)
$g.DrawString("Open source $([char]0x00B7) Rust $([char]0x00B7) Windows", $small, $soft, (New-Object System.Drawing.RectangleF 0, 220, $panelW, 18), $fmt)

# A hairline in the brand colours where the art meets the text area.
$edge = New-Object System.Drawing.Drawing2D.LinearGradientBrush (New-Object System.Drawing.Rectangle $panelW, 0, 2, 312), ([System.Drawing.Color]::FromArgb(90, $cyan)), ([System.Drawing.Color]::FromArgb(90, $violet)), 90.0
$g.FillRectangle($edge, $panelW, 0, 2, 312)
Save-Bmp $bmp 'dialog.bmp'
$g.Dispose(); $bmp.Dispose()

# ----- banner.bmp: white for the page title and description, the logo tile on the right -----
$bmp, $g = New-Canvas 493 58
$fade = New-Object System.Drawing.Rectangle 300, 0, 193, 58
$fadeBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $fade, ([System.Drawing.Color]::FromArgb(0, $cyan)), ([System.Drawing.Color]::FromArgb(40, $violet)), 0.0
$g.FillRectangle($fadeBrush, $fade)
$tile = Get-RoundedRect 441 9 40 40 10
$tileBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush (New-Object System.Drawing.Rectangle 441, 9, 40, 40), $cyan, $violet, 45.0
$g.FillPath($tileBrush, $tile)
Draw-Cube $g 461 29 25
$line = New-Object System.Drawing.Drawing2D.LinearGradientBrush (New-Object System.Drawing.Rectangle 0, 56, 493, 2), $cyan, $violet, 0.0
$g.FillRectangle($line, 0, 56, 493, 2)
Save-Bmp $bmp 'banner.bmp'
$g.Dispose(); $bmp.Dispose()
