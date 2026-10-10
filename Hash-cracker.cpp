//ITT-310 
//Passion Project: Password Cracker
//Cristian Holmes

#define _CRT_SECURE_NO_WARNINGS

#include <stdio.h>   //used for file I/O operations like fopen, fgets, fclose, etc.
#include <stdint.h>  //used for fixed-width integer types like uint32_t, which are essential for our hashing function to ensure consistent behavior across platforms.
#include <string.h>  //used for string manipulation and comparison functions like strcmp, strcpy, etc.
#include <windows.h> //used for Sleep() and system("cls") to clear the console for better user experience.

#define MAX_PASSWORDS 20 //approximate number of passwords in the file
#define MAX_LINE 256 //max length of each password line
#define NAME 64
#define EMAIL 64
#define MAX_SIZE 2054

// All functions
void story();
int  open_passwords();
int  open_hashes(const char hash_table[10][MAX_SIZE]);
int  compare_hashes(const char hash_table[10][MAX_SIZE]);
char userNameEmail();
int  menu();
int  main();
void block_hash128(const char* string, uint32_t out[4]);   //input is a null terminated string. output is an array of 4, 32 bit integers (128 total bits).
void hash128_to_hex(const uint32_t hash[4], char out[33]); //input is the 128 bits split into 4, 32 bit integers. output is 32 character hex string + null terminator.

int hash_count = 0; //global variable to keep track of how many hashes have been generated from the password file.

// Global arrays to store the hashed passwords and their plaintext equivalents.
char hashed_passwords[MAX_PASSWORDS][33] = {0};  //32-character hex hash + null terminator
char plaintext_passwords[MAX_PASSWORDS][MAX_LINE] = {0}; //store original plaintext passwords

// Company hash table (known hashes from the company file).
const char hash_table[10][MAX_SIZE] = {
    "e52b8ede63e1c57e3b2ba6f7e2b93d19",
    "a4c9f03e7bd12c58f6a1d94e2b77c0af",
    "5e8b1cfa92d4470e3f1ab6c8d0e25439",
    "c1f47a0d9b82e63f54aa1c0be7d392ef",
    "9d03b7e2c4fa18e65b0c2d7f3a9148bc",
    "f28c0e5b1d93a74c6b2f89de0347a1ff",
    "7b4e1a9cf203d85e6f19c0ab54d7e3f2",
    "e6d1f0b39a74c82d5f0e3c9a1b7d54c8",
    "3fa7c1d9e04b52a6c8f1e3d0b79a4c2e",
    "d0b4e7c1a9f2385d74c1e0f3b6a5928f"
};

// Hashing function inspired by FNV, Knuth, and MurmurHash. 
// This is non-cryptographic. Not considered to be 
// secure due to simplicity and reversible patterns. 
// Designed to represent a simple hashing function.
void block_hash128(const char* string, uint32_t out[4]) {

    //intialization vectors (IVs). each one develop independently.
    uint32_t h0 = 2166136261u;
    uint32_t h1 = 1234567891u;
    uint32_t h2 = 362436069u;
    uint32_t h3 = 521288629u;

    while (*string) { //Loop that continues until the null terminator is reached.
        unsigned char c = (unsigned char)*string++; //Get the current character (avoid sign extension issues) and move to the next one.
        h0 = (h0 ^ c) * 16777619u; //XOR bitwise operator (compares bits, returns 1 (different) or 0 (same)) the character with the current hash value and multiply by the FNV prime 16777619to mix the bits.
        h1 = (h1 + c) * 2654435761u; //Adds the character to the current hash value and multiplies by Knuth's multiplicative constant 2654435761 to further mix the bits.
        h2 = (h2 ^ (c + h1)) * 2246822519u; //Adds the character to h1, XORs with h2, and multiplies by another large prime 2246822519 to continue mixing.
        h3 = (h3 + (c ^ h2)) * 3266489917u; //Adds the character XORed with h2 to h3 and multiplies by yet another large prime 3266489917 to finalize the mixing of bits.
    }

    //Store each of the 4 hash values into the output array, representing the final 128-bit hash.
    out[0] = h0;
    out[1] = h1;
    out[2] = h2;
    out[3] = h3;
}

//Converts the 128 bit hash (4, 32 bit integers) into a 
//32 character hex string (plus null terminator).
void hash128_to_hex(const uint32_t hash[4], char out[33]) { //input 128 bit hash. output is a 32 character hex string + null terminator.
    static const char* hex = "0123456789abcdef"; //hexadecimal character table for conversion.

    //Loop over each 32 bit integer in the hash. Copying into variable to keep original hash array unchanged.
    for (int i = 0; i < 4; ++i) {
        uint32_t variable = hash[i];

        //Convert each 32 bit integer into 8 hexadecimal characters. Looping from the end to the beginning to get the correct order.
        for (int j = 7; j >= 0; --j) {
            out[i * 8 + j] = hex[variable & 0xF]; //Get the last 4 bits of variable and convert to hex character using the hex table.
            variable >>= 4;
        }
    }
    out[32] = '\0'; //creates a valid C-string output (adds null terminator).
}

// Opens the file that contains possible passwords.
int open_passwords() {
    system("cls");

    FILE* passwords = fopen("C:\\Users\\cholm\\source\\repos\\ITT-310-Passion-Project-Password-Cracker\\ITT-310-passwordOptions.txt", "r"); //file path to the password file and opens in read mode.

    char buffer[MAX_LINE] = { 0 };

    // Hash storage
    uint32_t hash_parts[4];
    char hex_output[33] = { 0 };

    // Error handling for file opening. if file cannot be opened or it is not found.
    if (passwords == NULL) {
        printf("Error opening file.\n");
        return 1;
    }

    printf("Old Passwords found in CypherWave Analytics and their Hashes found from a vulnerable hash function:\n");

    hash_count = 0; //reset for safety

    // Loop to read each line of the file and store into an array
    while (fgets(buffer, sizeof(buffer), passwords) != NULL && hash_count < MAX_PASSWORDS) {

        // Remove newline if present
        buffer[strcspn(buffer, "\r\n")] = 0;

        // Skip empty lines
        if (buffer[0] == '\0')
            continue;

        // Store plaintext password for later match reporting
        strcpy(plaintext_passwords[hash_count], buffer);

        // Compute the 128-bit hash
        block_hash128(buffer, hash_parts);

        // Convert to hex string into local buffer
        hash128_to_hex(hash_parts, hex_output);

        // Store the hashed password in the global array and increment hash count.    
        strcpy(hashed_passwords[hash_count], hex_output);
        hash_count++;

        // Print password + hash
        printf("Password: %-20s  Hash: %s\n", buffer, hex_output); //"-20" is used for clean output (alignment).
    }

    system("pause");

    // Debugging lines to check if the hashed passwords are being stored correctly in the global array.
    printf("\nDEBUG: Stored %d hashed passwords.\n", hash_count);
    for (int i = 0; i < hash_count; i++) {
        printf("DEBUG HASH[%d]: %s\n", i, hashed_passwords[i]);
    }

    // Cose the file.
    fclose(passwords);

    compare_hashes(hash_table);

    return 0;
}

// Opens the file that contains the company hashes.
int open_hashes(const char hash_table[10][MAX_SIZE]) {

    system("cls");

    printf("CypherWave Analytics file containing hashes.\n");

    //Print the known hashes from the company. 
    printf("Known Hashes from the Company file companyData.txt:\n");
    for (int i = 0; i < 10; ++i) {
        printf("%s\n", hash_table[i]);
    }

    system("pause");

    open_passwords();

    return 0;
}

// Compares all generated hashes against the company's known hashes.
int compare_hashes(const char hash_table[10][MAX_SIZE]) {

    system("cls");

    printf("Comparing generated hashes to company hashes...\n\n");

	Sleep(2000); //pause for dramatic effect

    int found = 0;

    // Loop through all hashed passwords generated from the file
    for (int i = 0; i < hash_count; i++) {

        // Loop through all known company hashes
        for (int j = 0; j < 10; j++) {

            // Compare the generated hash to the company hash
            if (strcmp(hashed_passwords[i], hash_table[j]) == 0) {

                printf("MATCH FOUND!\n");
                printf("  Company Hash:        %s\n", hash_table[j]);
                printf("  Generated Hash:      %s\n", hashed_passwords[i]);
                printf("  Plaintext Password:  %s\n\n", plaintext_passwords[i]); //returns the password that matched

                found = 1;

				Sleep(3000); //pause to allow user to read the match

            }
        }
    }

    if (!found) {
        printf("No matches found.\n");
    }

    printf("Hack is complete.\nLeaving the program...\n");

	Sleep(3000);

    return 0;
}

char userNameEmail() {
    system("cls");

    // Storage for user's name and email.
    char name[NAME];
    char email[EMAIL];

    printf("Enter name and email to start the network.\nEnter exit to leave the program.\n");

    // Get user's name.
    printf("Full Name:\n");
    fgets(name, sizeof(name), stdin);
    name[strcspn(name, "\n")] = 0; //remove newline character

    if (strcmp(name, "exit") == 0) {
        printf("Exiting program.\n");
        return 0;
    }

    char* space = strchr(name, ' '); //check for space in name for basic validation (first and last name).
    if (space == NULL) {
        printf("Invalid name entry. Please enter first and last name.\n");
        system("pause");
        menu();
        return 0;
    }

    // Get user's email.
    printf("Email:\n");
    fgets(email, sizeof(email), stdin);
    email[strcspn(email, "\n")] = 0;

    char* at = strchr(email, '@'); //check for @ symbol in email for basic validation.
    char* dot = strrchr(email, '.'); //check for . symbol in email for basic validation.
    if (at == NULL || dot == NULL || at > dot) {
        printf("Invalid email entry. Please enter a valid email address.\n");
        system("pause");
        menu();
        return 0;
    }

    // Print user's name and email then starts the hack on the company.
    printf("User Name: %s\nUser Email: %s\n", name, email);
    printf("Verification successful. Starting the hack on the company.\n");
    Sleep(2000);

    open_hashes(hash_table);

    return 0;
}

int menu() {
    system("cls");
    printf("Welcome to the Password Cracker!\n\n");

    story();

    system("pause");

    system("cls");

	// Prompts user input and handles the input to either start the hack or exit the program.
    char input[10];
    printf("Enter hack to start the hack on the company\nEnter exit to leave\n");
    fgets(input, sizeof(input), stdin);

    input[strcspn(input, "\n")] = '\0'; //remove newline character from input

    // Moves user to menu() for name and email verification before starting program.
    if (strcmp(input, "hack") == 0) {
        userNameEmail();
    }

    // Option for user to exit program.
    else if (strcmp(input, "exit") == 0) {
        printf("Exiting program.\n");
        return 0;
    }

    // Error handling.
    else {
        printf("Invalid input. Please try again.\n");
        Sleep(1500);
        menu();
    }

    system("cls");
    system("pause");

    return 0;
}

void story() {
    // Story to explain the situation.
    printf("First, a story:\n\n");

    printf("CipherWave Analytics, a mid-sized data-processing firm, had been running on outdated\n");
    printf("internal systems for years. During a routine server migration, an attacker exploited\n");
    printf("an old file-sharing service the company had forgotten to decommission.\n\n");

    printf("Once inside, the attacker discovered two critical files: an archive of legacy\n");
    printf("plaintext passwords used by former employees, and a newer file containing 32-character\n");
    printf("hexadecimal hashes generated from the company's custom 128-bit hashing function.\n\n");

    printf("Because the hashing system had been bolted on late in development and never properly\n");
    printf("integrated into the company's security process, the hash file was stored in the same\n");
    printf("directory as the old password archive. This allowed the attacker to compare the leaked\n");
    printf("plaintext passwords with their corresponding 128-bit hashes.\n\n");

    printf("With both the old passwords and the predictable hash outputs exposed, CipherWave\n");
    printf("Analytics became extremely vulnerable, forcing the company into a full security\n");
    printf("shutdown and incident-response investigation.\n\n");
}

// Main function to start the program. prompts user for input to start or exit the program.
int main() {
    menu();
    return 0;
}