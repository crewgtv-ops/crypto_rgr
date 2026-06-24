#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <dlfcn.h>
#include <sys/stat.h>
#include "crypto_interface.h"

typedef const AlgorithmInfo* (*get_algorithm_info_t)();
typedef size_t (*get_output_size_t)(size_t, int);
typedef int (*crypto_func_t)(ConstBuffer, ConstBuffer, MutBuffer*);

enum class CipherType {
    Exit = 0,
    Atbash = 1,
    Gronsfeld = 2,
    Unknown
};

bool file_exists(const std::string& path) {
    struct stat buffer;
    return (stat(path.c_str(), &buffer) == 0);
}

std::string get_lib_name(CipherType type) {
    switch (type) {
        case CipherType::Atbash:   return "./libatbash.so";
        case CipherType::Gronsfeld: return "./libgronsfeld.so";
        default: return "";
    }
}

void safe_clear(std::vector<uint8_t>& vec) {
    std::fill(vec.begin(), vec.end(), 0);
    vec.clear();
}

int main() {
    srand(static_cast<unsigned int>(time(nullptr)));
    while (true) {
        std::cout << "\nГлавное меню\n";
        std::cout << "1. Шифр Атбаш\n";
        std::cout << "2. Шифр Гронсфельда\n";
        std::cout << "0. Выход\n";
        std::cout << "Выберите действие: ";
        
        int choice_int;
        if (!(std::cin >> choice_int)) {
            std::cin.clear();
            std::string dummy;
            std::cin >> dummy;
            std::cout << "Неверный ввод.\n";
            continue;
        }

        if (choice_int == 0) {
            break;
        }

        CipherType choice = CipherType::Unknown;
        if (choice_int == 1) choice = CipherType::Atbash;
        if (choice_int == 2) choice = CipherType::Gronsfeld;

        if (choice == CipherType::Unknown) {
            std::cout << "Неверный выбор.\n";
            continue;
        }

        std::string lib_name = get_lib_name(choice);
        void* handle = dlopen(lib_name.c_str(), RTLD_LAZY);
        if (!handle) {
            std::cout << "Не удалось загрузить библиотеку: " << dlerror() << "\n";
            continue;
        }

        get_algorithm_info_t get_info_fn = reinterpret_cast<get_algorithm_info_t>(dlsym(handle, "get_algorithm_info"));
        get_output_size_t get_size_fn = reinterpret_cast<get_output_size_t>(dlsym(handle, "get_output_size"));
        crypto_func_t encrypt_fn = reinterpret_cast<crypto_func_t>(dlsym(handle, "encrypt"));
        crypto_func_t decrypt_fn = reinterpret_cast<crypto_func_t>(dlsym(handle, "decrypt"));

        if (!get_info_fn || !get_size_fn || !encrypt_fn || !decrypt_fn) {
            std::cout << "Ошибка загрузки функций из библиотеки.\n";
            dlclose(handle);
            continue;
        }

        const AlgorithmInfo* info = get_info_fn();

        while (true) {
            std::cout << "\nМеню шифра: " << info->algorithm_name << " ---\n";
            std::cout << "1. Запуск генератора ключей\n";
            std::cout << "2. Зашифровать\n";
            std::cout << "3. Расшифровать\n";
            std::cout << "0. Назад в главное меню\n";
            std::cout << "Выберите действие: ";
            
            int action;
            if (!(std::cin >> action)) {
                std::cin.clear();
                std::string dummy;
                std::cin >> dummy;
                std::cout << "Неверный ввод.\n";
                continue;
            }

            if (action == 0) {
                break;
            }

            if (action == 1) {
                if (info->key_size == 0) {
                    std::cout << "Для данного шифра ключ не требуется.\n";
                } else {
                    std::cout << "Сгенерированный ключ: ";
                    for (size_t i = 0; i < info->key_size; ++i) {
                        std::cout << static_cast<char>('0' + (rand() % 10));
                    }
                    std::cout << "\n";
                }
                continue;
            }

            if (action != 2 && action != 3) {
                std::cout << "Неверный выбор.\n";
                continue;
            }

            bool enc = (action == 2);

            std::cout << "\n1. Текст\n";
            std::cout << "2. Файл\n";
            std::cout << "0. Назад\n";
            std::cout << "Выберите источник данных: ";
            int target;
            if (!(std::cin >> target)) {
                std::cin.clear();
                std::string dummy;
                std::cin >> dummy;
                std::cout << "Неверный ввод.\n";
                continue;
            }

            if (target == 0) {
                continue;
            }

            std::vector<uint8_t> key_bytes;
            if (info->key_size > 0) {
                std::cout << "Введите числовой ключ: ";
                std::string key_str;
                std::cin >> key_str;
                key_bytes.assign(key_str.begin(), key_str.end());
            }

            ConstBuffer key_buf = { key_bytes.data(), key_bytes.size() };

            if (target == 1) {
                std::cin.ignore(256, '\n');
                std::cout << "Введите текст: ";
                std::string input_text;
                std::getline(std::cin, input_text);

                if (input_text.empty()) {
                    std::cout << "Текст пуст.\n";
                    safe_clear(key_bytes);
                    continue;
                }

                std::vector<uint8_t> in_bytes(input_text.begin(), input_text.end());
                size_t out_size = get_size_fn(in_bytes.size(), enc ? 1 : 2);
                std::vector<uint8_t> out_bytes(out_size);

                ConstBuffer in_buf = { in_bytes.data(), in_bytes.size() };
                MutBuffer out_buf = { out_bytes.data(), out_bytes.size() };

                int res = enc ? encrypt_fn(key_buf, in_buf, &out_buf) : decrypt_fn(key_buf, in_buf, &out_buf);

                if (res == 0) {
                    std::string output_text(out_bytes.begin(), out_bytes.end());
                    std::cout << "Результат: " << output_text << "\n";
                } else {
                    std::cout << "Ошибка выполнения операции.\n";
                }

                safe_clear(in_bytes);
                safe_clear(out_bytes);
            } 
            else if (target == 2) {
                std::cout << "Введите путь к исходному файлу: ";
                std::string in_path;
                std::cin >> in_path;

                if (!file_exists(in_path)) {
                    std::cout << "Файл не существует.\n";
                    safe_clear(key_bytes);
                    continue;
                }

                std::cout << "Введите путь к выходящему файлу: ";
                std::string out_path;
                std::cin >> out_path;

                if (in_path == out_path) {
                    std::cout << "Пути файлов не должны совпадать.\n";
                    safe_clear(key_bytes);
                    continue;
                }

                std::ifstream infile(in_path, std::ios::binary | std::ios::ate);
                if (!infile.is_open()) {
                    std::cout << "Не удалось открыть файл для чтения.\n";
                    safe_clear(key_bytes);
                    continue;
                }

                std::streamsize size = infile.tellg();
                infile.seekg(0, std::ios::beg);

                if (size < 0 || size == 0) {
                    std::cout << "Файл пуст.\n";
                    infile.close();
                    safe_clear(key_bytes);
                    continue;
                }

                std::vector<uint8_t> in_bytes(static_cast<size_t>(size));
                if (!infile.read(reinterpret_cast<char*>(in_bytes.data()), size)) {
                    std::cout << "Ошибка чтения файла.\n";
                    infile.close();
                    safe_clear(in_bytes);
                    safe_clear(key_bytes);
                    continue;
                }
                infile.close();

                size_t out_size = get_size_fn(in_bytes.size(), enc ? 1 : 2);
                std::vector<uint8_t> out_bytes(out_size);

                ConstBuffer in_buf = { in_bytes.data(), in_bytes.size() };
                MutBuffer out_buf = { out_bytes.data(), out_bytes.size() };

                int res = enc ? encrypt_fn(key_buf, in_buf, &out_buf) : decrypt_fn(key_buf, in_buf, &out_buf);

                if (res == 0) {
                    std::ofstream outfile(out_path, std::ios::binary);
                    if (outfile.is_open()) {
                        outfile.write(reinterpret_cast<const char*>(out_bytes.data()), out_bytes.size());
                        outfile.close();
                        std::cout << "Операция успешно завершена.\n";
                    } else {
                        std::cout << "Не удалось открыть файл для записи.\n";
                    }
                } else {
                    std::cout << "Ошибка выполнения криптографической операции.\n";
                }

                safe_clear(in_bytes);
                safe_clear(out_bytes);
            } 
            else {
                std::cout << "Неверный выбор.\n";
            }

            safe_clear(key_bytes);
        }

        dlclose(handle);
    }

    std::cout << "Программа завершила работу.\n";
    return 0;
}
