#include "crypto_interface.h"

extern "C" {
    const AlgorithmInfo* get_algorithm_info() {
        static AlgorithmInfo info = {"Atbash", 0};
        return &info;
    }

    size_t get_output_size(size_t input_size, int operation_type) {
        (void)operation_type;
        return input_size;
    }

    int encrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
        (void)key;
        if (!output || output->size < input.size) {
            return 1;
        }
        for (size_t i = 0; i < input.size; ++i) {
            uint8_t ch = input.data[i];
            if (ch >= 'a' && ch <= 'z') {
                output->data[i] = static_cast<uint8_t>('z' - (ch - 'a'));
            } else if (ch >= 'A' && ch <= 'Z') {
                output->data[i] = static_cast<uint8_t>('Z' - (ch - 'A'));
            } else if (ch >= '0' && ch <= '9') {
                output->data[i] = static_cast<uint8_t>('9' - (ch - '0'));
            } else {
                output->data[i] = ch;
            }
        }
        return 0;
    }

    int decrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
        return encrypt(key, input, output);
    }
}