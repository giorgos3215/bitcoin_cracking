import argparse
import base58

def main():
    parser = argparse.ArgumentParser(description='Convert a file of Bitcoin addresses to a binary format.')
    parser.add_argument('input_file', type=str, help='Path to the input file (text format).')
    parser.add_argument('output_file', type=str, help='Path to the output file (binary format).')
    args = parser.parse_args()

    with open(args.input_file, 'r') as f_in, open(args.output_file, 'wb') as f_out:
        for line in f_in:
            address = line.strip()
            if address:
                try:
                    decoded_address = base58.b58decode(address)
                    f_out.write(decoded_address)
                except Exception as e:
                    print(f"Error decoding address {address}: {e}")

if __name__ == '__main__':
    main()
