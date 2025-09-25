# Makefile for Go Training Assignment
.PHONY: build clean test encrypt decrypt sample-data

# Build the application
build:
	go build -o file-encryptor main.go

# Clean build artifacts
clean:
	rm -f file-encryptor imp-data.txt imp-data-enc.txt imp-data-dec.txt

# Run tests (if any)
test:
	go test -v ./...

# Create sample data for testing
sample-data:
	@echo '{"id": 1, "name": "John Doe", "email": "john@example.com", "role": "admin"}' > imp-data.txt
	@echo '{"id": 2, "name": "Jane Smith", "email": "jane@example.com", "role": "user"}' >> imp-data.txt
	@echo '{"id": 3, "name": "Bob Johnson", "email": "bob@example.com", "role": "moderator"}' >> imp-data.txt
	@echo '{"id": 4, "name": "Alice Brown", "email": "alice@example.com", "role": "user"}' >> imp-data.txt
	@echo '{"id": 5, "name": "Charlie Wilson", "email": "charlie@example.com", "role": "admin"}' >> imp-data.txt
	@echo 'Sample data created in imp-data.txt'

# Encrypt the sample file
encrypt: build sample-data
	./file-encryptor encrypt --file ./imp-data.txt --key "bHB&fuw2GD*I@B" --out ./imp-data-enc.txt
	@echo 'File encrypted successfully!'

# Decrypt the encrypted file
decrypt: build
	./file-encryptor decrypt --file ./imp-data-enc.txt --key "bHB&fuw2GD*I@B" --out ./imp-data-dec.txt
	@echo 'File decrypted successfully!'

# Full test cycle
full-test: clean build sample-data encrypt decrypt
	@echo 'Comparing original and decrypted files:'
	@if diff imp-data.txt imp-data-dec.txt > /dev/null; then \
		echo 'SUCCESS: Files match perfectly!'; \
	else \
		echo 'ERROR: Files do not match!'; \
		exit 1; \
	fi

# Install Go dependencies (if needed)
deps:
	go mod tidy

# Help
help:
	@echo 'Available targets:'
	@echo '  build       - Build the application'
	@echo '  clean       - Clean build artifacts'
	@echo '  test        - Run tests'
	@echo '  sample-data - Create sample data for testing'
	@echo '  encrypt     - Build and encrypt sample data'
	@echo '  decrypt     - Decrypt the encrypted file'
	@echo '  full-test   - Complete test cycle (build, encrypt, decrypt, verify)'
	@echo '  deps        - Install/update Go dependencies'
	@echo '  help        - Show this help message'
