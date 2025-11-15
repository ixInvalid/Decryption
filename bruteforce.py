from Crypto.Cipher import AES
import itertools
import string
import time

def bruteforce():
    try:
        # read the necessary files
        with open("ciphertext", "rb") as f:
            ciphertext = f.read()
        with open("nonce", "rb") as f:
            nonce = f.read()
    except FileNotFoundError as e:
        print(f"Could Not Find File: {e.filename}")
        return

    print("[ Starting Bruteforce ]")
    print("Trying 308,915,776 Keys")

    start_time = time.time()

    # define the keyspace (A-Z) and key length (6)
    charset = string.ascii_uppercase
    key_length = 6

    # create the generator for all possible key combinations
    # using itertools.product for this
    key_combinations = itertools.product(charset, repeat=key_length)

    # loop through every single combination
    for guess_tuple in key_combinations:
        # status of the bruteforce

        # if guess_tuple[2:] == ('A', 'A', 'A', 'A'):
        #     current_time = time.strftime("%H:%M:%S")
        #     print(f"[ {current_time} ] Trying Keys Around: {"".join(guess_tuple)}")

        # recreate the key, just like in encryption.py
        key_base = "".join(guess_tuple)
        full_key_string = key_base * 4
        key_bytes = bytes(full_key_string, 'utf-8')

        # attempt to decrypt using this guessed key
        try:
            # create a new cipher object with the guessed key and known nonce
            cipher_dec = AES.new(key_bytes, AES.MODE_EAX, nonce=nonce)

            # decrypt the ciphertext
            potential_plaintext = cipher_dec.decrypt(ciphertext)

            # check if the decryption is correct.
            if potential_plaintext.isascii() and b' the ' in potential_plaintext:
                decoded_text = potential_plaintext.decode('utf-8')

                end_time = time.time()
                elapsed = end_time - start_time

                print()
                print("Key Found!")
                print(f"Time Elapsed: {elapsed:.2f} Seconds")
                print(f"Base Key: {key_base}")
                print(f"Full Key: {full_key_string}")
                print("\nPlaintext:")
                print(decoded_text)

                # save the solution to a file for the assignment
                try:
                    with open("solution.txt", "w", encoding="utf-8") as f:
                        f.write(f"Base Key: {key_base}\n")
                        f.write(f"Full Key: {full_key_string}\n\n")
                        f.write(f"Plaintext:\n{decoded_text}\n")
                    print("Solution Has Been Saved to solution.txt")
                except IOError as e:
                    print(f"Could Not Write Solution to File: {e}")
                return  # exit the function

        except (UnicodeDecodeError, ValueError):
            continue

    end_time = time.time()

    print()
    print("\nFAILED")
    print(f"Bruteforce Complete After {end_time - start_time:.2f} Seconds.")


if __name__ == "__main__":
    bruteforce()
