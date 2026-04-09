#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <openssl/cms.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/modes.h>
#include <openssl/aes.h>
#include <openssl/pem.h>

typedef void (*ocb128_f)(const unsigned char *in, unsigned char *out, size_t blocks, const void *key, size_t start_block_num, unsigned char offset_i[16], const unsigned char L_[][16], unsigned char checksum[16]);
typedef void (*block128_f)(const unsigned char in[16], unsigned char out[16], const void *key);
extern void aesni_ocb_encrypt(const unsigned char *in, unsigned char *out, size_t blocks, const void *key, size_t start_block_num, unsigned char offset_i[16], const unsigned char L_[][16], unsigned char checksum[16]);
extern void aesni_encrypt(const unsigned char *in, unsigned char *out, const void *key);
extern void aesni_decrypt(const unsigned char *in, unsigned char *out, const void *key);
extern int aesni_set_encrypt_key(const unsigned char *userKey, int bits, AES_KEY *key);
extern int aesni_set_decrypt_key(const unsigned char *userKey, int bits, AES_KEY *key);

X509 *server_cert = NULL;
EVP_PKEY *server_key = NULL;

void load_credentials() {
    BIO *kb = BIO_new_file("server_key.pem", "r");
    BIO *cb = BIO_new_file("server_cert.pem", "r");
    if (!kb || !cb) exit(1);
    server_key = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
    server_cert = PEM_read_bio_X509(cb, NULL, NULL, NULL);
    BIO_free(kb); BIO_free(cb);
}

void give_shell() { // qemu broke, ok
    printf("[SERVER] *** shell gibd ***\n");
    char *args[] = {"/bin/cat", "flag.txt", NULL};
    execve("/bin/cat", args, NULL);
    exit(0);
}

typedef struct {
    char padding[112];      // 7 blocks of 16 bytes
    void (*callback)(void); // offset 112 (start of 8th block)
    char tail[8];           // pad to 128 total
} RequestContext;

void dummy_callback() { }

void handle_encryption(int sock, const unsigned char *input, int len) {
    RequestContext *ctx = malloc(sizeof(RequestContext) + 16);
    memset(ctx->padding, 'B', 112);
    ctx->callback = dummy_callback; 
    free(ctx); // free [ tcache ]
    
    // and here we go again
    unsigned char *buffer = malloc(sizeof(RequestContext) + 16); 
    
    AES_KEY aes_key, aes_dec_key;
    unsigned char key[16] = {0};
    unsigned char iv[12] = {0};
    unsigned char tag[16];
    
    aesni_set_encrypt_key(key, 128, &aes_key);
    aesni_set_decrypt_key(key, 128, &aes_dec_key);
    
    OCB128_CONTEXT *ocb = CRYPTO_ocb128_new(&aes_key, &aes_dec_key, 
                                            (block128_f)aesni_encrypt, 
                                            (block128_f)aesni_decrypt, 
                                            (ocb128_f)aesni_ocb_encrypt);
    CRYPTO_ocb128_setiv(ocb, iv, 12, 16);
    
    // well; if len was 120, then
    // b0..111 ; enc
    // b112..119 ; skipped
    // b112 ; pop callback plz
    CRYPTO_ocb128_encrypt(ocb, input, buffer, len);
    CRYPTO_ocb128_finish(ocb, tag, 16);
    
    send(sock, buffer, 128, 0);
    
    CRYPTO_ocb128_cleanup(ocb);
    free(buffer);
}

void handle_validation(int sock, const unsigned char *data, int len) {
    BIO *bio = BIO_new_mem_buf(data, len);
    CMS_ContentInfo *cms = d2i_CMS_bio(bio, NULL);
    
    if (cms) {
        BIO *out = BIO_new(BIO_s_null());
        if (CMS_decrypt(cms, server_key, server_cert, NULL, out, 0)) {
             send(sock, "OK", 2, 0);
        } else {
             send(sock, "NO", 2, 0);
        }
        BIO_free(out);
        CMS_ContentInfo_free(cms);
    }
    BIO_free(bio);
}

void handle_client(int sock) {
    unsigned char cmd;
    if (recv(sock, &cmd, 1, 0) <= 0) return;
    
    uint32_t len;
    if (recv(sock, &len, 4, 0) <= 0) return;
    
    unsigned char *buf = malloc(len);
    if (!buf) return;
    
    int received = 0;
    while(received < len) {
        int r = recv(sock, buf + received, len - received, 0);
        if (r <= 0) break;
        received += r;
    }
    
    if (cmd == 0x01) { 
        handle_encryption(sock, buf, len);
    } 
    else if (cmd == 0x02) {
        handle_validation(sock, buf, len);
    }
    
    free(buf);
    close(sock);
    exit(0);
}

int main(int argc, char **argv) {
    int port = 1337;
    int server_fd, new_socket;
    struct sockaddr_in address;
    int opt = 1;
    int addrlen = sizeof(address);

    load_credentials();
    
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
        perror("socket failed");
        exit(EXIT_FAILURE);
    }
    
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(port);
    
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("bind failed");
        exit(EXIT_FAILURE);
    }
    
    if (listen(server_fd, 3) < 0) {
        perror("listen");
        exit(EXIT_FAILURE);
    }
    
    printf("[SERVER] Forking Server listening on port %d\n", port);
    
    while(1) {
        if ((new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen)) < 0) {
            perror("accept");
            continue;
        }
        
        if (fork() == 0) {
            close(server_fd);
            handle_client(new_socket);
        } else {
            close(new_socket);
        }
    }
    return 0;
}