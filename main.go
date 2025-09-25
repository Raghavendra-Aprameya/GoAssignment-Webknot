package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"sync"
)

// Job represents a work unit for processing a line
type Job struct {
	LineNumber int
	Content    string
}

// Result represents the processed result
type Result struct {
	LineNumber int
	Content    string
	Error      error
}

// EncryptionManager handles AES-GCM encryption/decryption
type EncryptionManager struct {
	key []byte
}

// NewEncryptionManager creates a new encryption manager with the given key
func NewEncryptionManager(keyString string) *EncryptionManager {
	// Create a 32-byte key from the input string using SHA-256
	hash := sha256.Sum256([]byte(keyString))
	return &EncryptionManager{key: hash[:]}
}

// Encrypt encrypts the given plaintext using AES-GCM
func (em *EncryptionManager) Encrypt(plaintext string) (string, error) {
	block, err := aes.NewCipher(em.key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt decrypts the given ciphertext using AES-GCM
func (em *EncryptionManager) Decrypt(ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(em.key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("ciphertext too short")
	}

	nonce, cipherData := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, cipherData, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

// FileProcessor handles concurrent file processing
type FileProcessor struct {
	encManager *EncryptionManager
	numWorkers int
}

// NewFileProcessor creates a new file processor
func NewFileProcessor(encManager *EncryptionManager) *FileProcessor {
	return &FileProcessor{
		encManager: encManager,
		numWorkers: runtime.NumCPU(),
	}
}

// ProcessFileEncrypt processes the input file and encrypts each line
func (fp *FileProcessor) ProcessFileEncrypt(inputPath, outputPath string) error {
	inputFile, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("failed to open input file: %w", err)
	}
	defer inputFile.Close()

	outputFile, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer outputFile.Close()

	// Create channels for jobs and results
	jobs := make(chan Job, 100)
	results := make(chan Result, 100)

	// Start worker goroutines
	var wg sync.WaitGroup
	for i := 0; i < fp.numWorkers; i++ {
		wg.Add(1)
		go fp.encryptWorker(jobs, results, &wg)
	}

	// Start result collector goroutine
	var writerWg sync.WaitGroup
	writerWg.Add(1)
	go fp.resultWriter(results, outputFile, &writerWg)

	// Read file line by line and send jobs
	scanner := bufio.NewScanner(inputFile)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		jobs <- Job{
			LineNumber: lineNumber,
			Content:    scanner.Text(),
		}
	}
	close(jobs)

	// Wait for all workers to finish
	wg.Wait()
	close(results)

	// Wait for writer to finish
	writerWg.Wait()

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading file: %w", err)
	}

	return nil
}

// ProcessFileDecrypt processes the encrypted file and decrypts each line
func (fp *FileProcessor) ProcessFileDecrypt(inputPath, outputPath string) error {
	inputFile, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("failed to open input file: %w", err)
	}
	defer inputFile.Close()

	outputFile, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer outputFile.Close()

	// Create channels for jobs and results
	jobs := make(chan Job, 100)
	results := make(chan Result, 100)

	// Start worker goroutines
	var wg sync.WaitGroup
	for i := 0; i < fp.numWorkers; i++ {
		wg.Add(1)
		go fp.decryptWorker(jobs, results, &wg)
	}

	// Start result collector goroutine
	var writerWg sync.WaitGroup
	writerWg.Add(1)
	go fp.resultWriter(results, outputFile, &writerWg)

	// Read file line by line and send jobs
	scanner := bufio.NewScanner(inputFile)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		jobs <- Job{
			LineNumber: lineNumber,
			Content:    scanner.Text(),
		}
	}
	close(jobs)

	// Wait for all workers to finish
	wg.Wait()
	close(results)

	// Wait for writer to finish
	writerWg.Wait()

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading file: %w", err)
	}

	return nil
}

// encryptWorker processes encryption jobs
func (fp *FileProcessor) encryptWorker(jobs <-chan Job, results chan<- Result, wg *sync.WaitGroup) {
	defer wg.Done()
	for job := range jobs {
		encrypted, err := fp.encManager.Encrypt(job.Content)
		results <- Result{
			LineNumber: job.LineNumber,
			Content:    encrypted,
			Error:      err,
		}
	}
}

// decryptWorker processes decryption jobs
func (fp *FileProcessor) decryptWorker(jobs <-chan Job, results chan<- Result, wg *sync.WaitGroup) {
	defer wg.Done()
	for job := range jobs {
		decrypted, err := fp.encManager.Decrypt(job.Content)
		results <- Result{
			LineNumber: job.LineNumber,
			Content:    decrypted,
			Error:      err,
		}
	}
}

// resultWriter writes results to the output file in order
func (fp *FileProcessor) resultWriter(results <-chan Result, outputFile *os.File, wg *sync.WaitGroup) {
	defer wg.Done()
	
	writer := bufio.NewWriter(outputFile)
	defer writer.Flush()
	
	resultMap := make(map[int]Result)
	expectedLine := 1
	
	for result := range results {
		if result.Error != nil {
			log.Printf("Error processing line %d: %v", result.LineNumber, result.Error)
			continue
		}
		
		resultMap[result.LineNumber] = result
		
		// Write results in order
		for {
			if res, exists := resultMap[expectedLine]; exists {
				writer.WriteString(res.Content + "\n")
				delete(resultMap, expectedLine)
				expectedLine++
			} else {
				break
			}
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: main.go <encrypt|decrypt> [options]")
		fmt.Println("\nEncrypt:")
		fmt.Println("  main.go encrypt --file ./input.txt --key <encryption-key> --out ./output.txt")
		fmt.Println("\nDecrypt:")
		fmt.Println("  main.go decrypt --file ./encrypted.txt --key <encryption-key> --out ./decrypted.txt")
		os.Exit(1)
	}

	command := os.Args[1]
	
	switch command {
	case "encrypt":
		encryptCmd := flag.NewFlagSet("encrypt", flag.ExitOnError)
		filePtr := encryptCmd.String("file", "", "Path to the input file")
		keyPtr := encryptCmd.String("key", "", "Encryption key")
		outPtr := encryptCmd.String("out", "", "Path to the output encrypted file")
		
		encryptCmd.Parse(os.Args[2:])
		
		if *filePtr == "" || *keyPtr == "" || *outPtr == "" {
			fmt.Println("All flags (--file, --key, --out) are required for encrypt command")
			encryptCmd.Usage()
			os.Exit(1)
		}
		
		fmt.Printf("Encrypting file: %s -> %s\n", *filePtr, *outPtr)
		
		encManager := NewEncryptionManager(*keyPtr)
		processor := NewFileProcessor(encManager)
		
		if err := processor.ProcessFileEncrypt(*filePtr, *outPtr); err != nil {
			log.Fatalf("Encryption failed: %v", err)
		}
		
		fmt.Println("Encryption completed successfully!")
		
	case "decrypt":
		decryptCmd := flag.NewFlagSet("decrypt", flag.ExitOnError)
		filePtr := decryptCmd.String("file", "", "Path to the encrypted file")
		keyPtr := decryptCmd.String("key", "", "Encryption key")
		outPtr := decryptCmd.String("out", "", "Path to the output decrypted file")
		
		decryptCmd.Parse(os.Args[2:])
		
		if *filePtr == "" || *keyPtr == "" || *outPtr == "" {
			fmt.Println("All flags (--file, --key, --out) are required for decrypt command")
			decryptCmd.Usage()
			os.Exit(1)
		}
		
		fmt.Printf("Decrypting file: %s -> %s\n", *filePtr, *outPtr)
		
		encManager := NewEncryptionManager(*keyPtr)
		processor := NewFileProcessor(encManager)
		
		if err := processor.ProcessFileDecrypt(*filePtr, *outPtr); err != nil {
			log.Fatalf("Decryption failed: %v", err)
		}
		
		fmt.Println("Decryption completed successfully!")
		
	default:
		fmt.Printf("Unknown command: %s\n", command)
		fmt.Println("Available commands: encrypt, decrypt")
		os.Exit(1)
	}
}