#include "crypto_interface.h"

extern "C" {
    const AlgorithmInfo* get_algorithm_info() {
        static AlgorithmInfo info = {"Gronsfeld", 6};
        return &info;
    }

    size_t get_output_size(size_t input_size, int operation_type) {
        (void)operation_type;
        return input_size;
    }

    int encrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
        if (!output || output->size < input.size) {
            return 1;
        }
        const uint8_t* k_data = key.data;
        size_t k_size = key.size;
        uint8_t default_key[] = {'3', '1', '4', '1', '5'};
        if (!k_data || k_size == 0) {
            k_data = default_key;
            k_size = 5;
        }
        for (size_t i = 0; i < input.size; ++i) {
            int shift = k_data[i % k_size] - '0';
            if (shift < 0 || shift > 9) {
                shift = 0;
            }
            output->data[i] = static_cast<uint8_t>((input.data[i] + shift) % 256);
        }
        return 0;
    }

    int decrypt(ConstBuffer key, ConstBuffer input, MutBuffer* output) {
        if (!output || output->size < input.size) {
            return 1;
        }
        const uint8_t* k_data = key.data;
        size_t k_size = key.size;
        uint8_t default_key[] = {'3', '1', '4', '1', '5'};
        if (!k_data || k_size == 0) {
            k_data = default_key;
            k_size = 5;
        }
        for (size_t i = 0; i < input.size; ++i) {
            int shift = k_data[i % k_size] - '0';
            if (shift < 0 || shift > 9) {
                shift = 0;
            }
            output->data[i] = static_cast<uint8_t>((input.data[i] - shift + 256) % 256);
        }
        return 0;
    }
}