from Crypto.Cipher import AES
import itertools
import string
import time
import multiprocessing
from tqdm import tqdm
import sys # Added for cleaner exit

# --- Globals for Worker Processes ---
g_ciphertext = None
g_nonce = None

def init_worker(ciphertext_arg, nonce_arg):
    global g_ciphertext, g_nonce
    g_ciphertext = ciphertext_arg
    g_nonce = nonce_arg

def check_key_worker(key_bytes):
    try:
        # 1. Attempt to Decrypt
        cipher_dec = AES.new(key_bytes, AES.MODE_EAX, nonce=g_nonce)
        potential_plaintext = cipher_dec.decrypt(g_ciphertext)

        # 2. Optimized Decryption Check
        if b' the ' in potential_plaintext:
            if potential_plaintext.isascii():
                # Found It!
                decoded_text = potential_plaintext.decode('ascii')

                # Reverse-Engineer the Key Components for Reporting
                full_key_string = key_bytes.decode('utf-8')
                key_base_length = len(full_key_string) // 4
                key_base = full_key_string[:key_base_length]

                # Return the Full Solution
                return key_base, full_key_string, decoded_text

    except ValueError:
        # Catch Any Crypto-Related Errors
        pass

    # Key Was Not Correct
    return None

def key_generator(charset, key_length):
    for guess_tuple in itertools.product(charset, repeat=key_length):
        key_base = "".join(guess_tuple)
        # assuming the key construction logic: base * 4
        full_key_string = key_base * 4

        # yield the key bytes directly
        yield bytes(full_key_string, 'utf-8')

def main():
    try:
        # Read the Necessary Files Just Once
        with open("ciphertext", "rb") as f:
            ciphertext = f.read()
        with open("nonce", "rb") as f:
            nonce = f.read()
    except FileNotFoundError as e:
        print(f"Could Not Find File: {e.filename}")
        sys.exit(1)

    # --- Setup Keyspace ---
    charset = string.ascii_uppercase
    key_length = 6

    # Use the Optimized Key Bytes Generator
    key_bytes_generator = key_generator(charset, key_length)

    # Calculate Total Keys for the Progress Bar
    total_keys = len(charset) ** key_length

    # --- Setup MultiProcessing ---
    num_cores = multiprocessing.cpu_count()
    print(f"[ Starting Bruteforce on {num_cores} Cores ]")

    # Use Formatted Bumber for Total Keys
    print(f"----- Trying {total_keys:,} Keys -----")
    print()

    start_time = time.time()

    with multiprocessing.Pool(
        processes=num_cores,
        initializer=init_worker,
        initargs=(ciphertext, nonce)
    ) as pool:

        # Create the tqdm Progress Bar Object
        pbar = tqdm(key_bytes_generator,
                    total=total_keys,
                    desc="Cracking Keys",
                    unit="key",
                    ncols=100)

        # Pass the pbar to imap
        for result in pool.imap_unordered(check_key_worker, pbar, chunksize=500000):

            # Check if the Result is NOT None
            if result:
                # Close the Progress Bar
                pbar.close()

                # Key Found!
                key_base, full_key_string, decoded_text = result

                # Stop All Other Worker Processes Immediately
                pool.terminate()

                end_time = time.time()
                elapsed = end_time - start_time

                print()
                print("Key Found!")
                print(f"Time Elapsed: {elapsed:.2f} Seconds")
                print(f"Base Key: {key_base}")
                print(f"Full Key: {full_key_string}")
                print("\nPlainText:")
                print(decoded_text)

                # save the solution to a file
                try:
                    with open("solution.txt", "w", encoding="utf-8") as f:
                        f.write(f"Base Key: {key_base}\n")
                        f.write(f"Full Key: {full_key_string}\n\n")
                        f.write(f"Plaintext:\n{decoded_text}\n")
                    print("Solution Has Been Saved to solution.txt")
                except IOError as e:
                    print(f"Could Not Write Solution to File: {e}")

                return # exit the function

    pbar.close()

    # if the loop finishes without finding anything
    end_time = time.time()
    print()
    print("FAILED")
    print(f"Bruteforce Complete After {end_time - start_time:.2f} Seconds. Key Not Found in the Defined KeySpace.")

if __name__ == "__main__":
    main()