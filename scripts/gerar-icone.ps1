<#
.SYNOPSIS
    Gera o icone do AntiSynaptics (assets\AntiSynaptics.ico + previa PNG).

.DESCRIPTION
    Escudo azul (protecao) com uma seta circular branca (restauracao do programa original)
    e um visto verde (arquivo limpo). Tamanhos 16 a 256 px; nos tamanhos pequenos o desenho
    e simplificado (escudo + visto) para continuar legivel.
#>
param([string]$Saida = (Join-Path $PSScriptRoot '..\assets'))

Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Saida | Out-Null

function Get-Escudo([float]$x, [float]$y, [float]$w, [float]$h) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    # Topo levemente arqueado, laterais retas e ponta inferior arredondada
    $p.AddBezier($x, $y + $h * 0.12, $x + $w * 0.30, $y + $h * 0.10, $x + $w * 0.42, $y + $h * 0.04, $x + $w * 0.50, $y)
    $p.AddBezier($x + $w * 0.50, $y, $x + $w * 0.58, $y + $h * 0.04, $x + $w * 0.70, $y + $h * 0.10, $x + $w, $y + $h * 0.12)
    $p.AddBezier($x + $w, $y + $h * 0.12, $x + $w, $y + $h * 0.55, $x + $w * 0.86, $y + $h * 0.82, $x + $w * 0.50, $y + $h)
    $p.AddBezier($x + $w * 0.50, $y + $h, $x + $w * 0.14, $y + $h * 0.82, $x, $y + $h * 0.55, $x, $y + $h * 0.12)
    $p.CloseFigure()
    return $p
}

function New-Icone([int]$t) {
    $bmp = New-Object System.Drawing.Bitmap($t, $t, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'; $g.CompositingQuality = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $pequeno = $t -le 24

    $m = [Math]::Max(1.0, $t * 0.04)
    $sx = $m; $sy = $m; $sw = $t - 2 * $m; $sh = $t - 2 * $m
    $escudo = Get-Escudo $sx $sy $sw $sh

    # Sombra suave (tamanhos grandes)
    if (-not $pequeno) {
        $sombra = Get-Escudo ($sx + $t * 0.015) ($sy + $t * 0.03) $sw $sh
        $g.FillPath((New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(70, 0, 0, 0))), $sombra)
    }
    # Escudo: degrade azul-escuro -> azul -> ciano
    $rect = [System.Drawing.RectangleF]::new([float]$sx, [float]$sy, [float]$sw, [float]$sh)
    $deg = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, [System.Drawing.Color]::FromArgb(255, 17, 37, 94), [System.Drawing.Color]::FromArgb(255, 14, 165, 233), 60.0)
    $mix = New-Object System.Drawing.Drawing2D.ColorBlend(3)
    $mix.Colors = @([System.Drawing.Color]::FromArgb(255, 15, 30, 80), [System.Drawing.Color]::FromArgb(255, 29, 78, 216), [System.Drawing.Color]::FromArgb(255, 6, 182, 212))
    $mix.Positions = @(0.0, 0.55, 1.0)
    $deg.InterpolationColors = $mix
    $g.FillPath($deg, $escudo)
    # Brilho no topo
    if (-not $pequeno) {
        $brilho = Get-Escudo ($sx + $sw * 0.08) ($sy + $sh * 0.05) ($sw * 0.84) ($sh * 0.48)
        $rb = [System.Drawing.RectangleF]::new([float]$sx, [float]$sy, [float]$sw, [float]($sh * 0.5))
        $gb = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rb, [System.Drawing.Color]::FromArgb(38, 255, 255, 255), [System.Drawing.Color]::FromArgb(0, 255, 255, 255), 90.0)
        $g.FillPath($gb, $brilho)
    }
    # Contorno
    $borda = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 147, 197, 253), [float][Math]::Max(1.0, $t * 0.035))
    $borda.LineJoin = 'Round'
    $g.DrawPath($borda, $escudo)

    $cx = $t * 0.5; $cy = $t * 0.49
    if (-not $pequeno) {
        # Seta circular de restauracao (branca)
        $r = $t * 0.245
        $esp = [float]($t * 0.075)
        $caneta = New-Object System.Drawing.Pen([System.Drawing.Color]::White, $esp)
        $caneta.StartCap = 'Round'; $caneta.EndCap = 'Flat'
        $g.DrawArc($caneta, [float]($cx - $r), [float]($cy - $r), [float](2 * $r), [float](2 * $r), [float]-50, [float]290)
        # Ponta da seta no fim do arco (angulo -120 graus)
        $ang = (-50 + 290) * [Math]::PI / 180
        $px = $cx + $r * [Math]::Cos($ang); $py = $cy + $r * [Math]::Sin($ang)
        $tan = $ang + [Math]::PI / 2
        $tam = $t * 0.12
        $pontos = @(
            (New-Object System.Drawing.PointF([float]($px + $tam * [Math]::Cos($tan)), [float]($py + $tam * [Math]::Sin($tan)))),
            (New-Object System.Drawing.PointF([float]($px + $tam * 0.75 * [Math]::Cos($ang)), [float]($py + $tam * 0.75 * [Math]::Sin($ang)))),
            (New-Object System.Drawing.PointF([float]($px - $tam * 0.75 * [Math]::Cos($ang)), [float]($py - $tam * 0.75 * [Math]::Sin($ang))))
        )
        $g.FillPolygon([System.Drawing.Brushes]::White, [System.Drawing.PointF[]]$pontos)
        $tamVisto = 0.13
        $espVisto = [float]($t * 0.075)
    } else {
        $tamVisto = 0.22
        $espVisto = [float][Math]::Max(2.0, $t * 0.16)
    }
    # Visto verde no centro (com contorno escuro para destacar)
    $v = $t * $tamVisto
    $pv = @(
        (New-Object System.Drawing.PointF([float]($cx - $v * 1.0), [float]($cy + $v * 0.05))),
        (New-Object System.Drawing.PointF([float]($cx - $v * 0.25), [float]($cy + $v * 0.75))),
        (New-Object System.Drawing.PointF([float]($cx + $v * 1.05), [float]($cy - $v * 0.70)))
    )
    if (-not $pequeno) {
        $fundo = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 6, 78, 59), [float]($espVisto * 1.6))
        $fundo.LineJoin = 'Round'; $fundo.StartCap = 'Round'; $fundo.EndCap = 'Round'
        $g.DrawLines($fundo, [System.Drawing.PointF[]]$pv)
    }
    $verde = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 74, 222, 128), $espVisto)
    $verde.LineJoin = 'Round'; $verde.StartCap = 'Round'; $verde.EndCap = 'Round'
    if ($pequeno) { $verde.Color = [System.Drawing.Color]::FromArgb(255, 134, 239, 172) }
    $g.DrawLines($verde, [System.Drawing.PointF[]]$pv)

    $g.Dispose()
    return $bmp
}

# Monta o .ico com imagens PNG (formato aceito pelo Windows Vista em diante)
$tamanhos = 16, 20, 24, 32, 40, 48, 64, 96, 128, 256
$pngs = foreach ($t in $tamanhos) {
    $b = New-Icone $t
    $ms = New-Object System.IO.MemoryStream
    $b.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    if ($t -eq 256) { $b.Save((Join-Path $Saida 'AntiSynaptics.png'), [System.Drawing.Imaging.ImageFormat]::Png) }
    $b.Dispose()
    , $ms.ToArray()
}
$ico = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter($ico)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$tamanhos.Count)
$offset = 6 + 16 * $tamanhos.Count
for ($i = 0; $i -lt $tamanhos.Count; $i++) {
    $t = $tamanhos[$i]
    $w.Write([byte]($(if ($t -ge 256) { 0 } else { $t }))); $w.Write([byte]($(if ($t -ge 256) { 0 } else { $t })))
    $w.Write([byte]0); $w.Write([byte]0); $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$pngs[$i].Length); $w.Write([uint32]$offset)
    $offset += $pngs[$i].Length
}
foreach ($p in $pngs) { $w.Write([byte[]]$p) }
$w.Flush()
[IO.File]::WriteAllBytes((Join-Path $Saida 'AntiSynaptics.ico'), $ico.ToArray())

# Previa com todos os tamanhos lado a lado
$larg = ($tamanhos | Measure-Object -Sum).Sum + 10 * ($tamanhos.Count + 1)
$prev = New-Object System.Drawing.Bitmap([int]$larg, 276)
$gp = [System.Drawing.Graphics]::FromImage($prev); $gp.Clear([System.Drawing.Color]::FromArgb(255, 243, 244, 246))
$x = 10
foreach ($t in $tamanhos) { $b = New-Icone $t; $gp.DrawImage($b, $x, 266 - $t); $x += $t + 10; $b.Dispose() }
$gp.Dispose(); $prev.Save((Join-Path $Saida 'previa-tamanhos.png'), [System.Drawing.Imaging.ImageFormat]::Png)
Write-Host "Icone gerado em $Saida"
