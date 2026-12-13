#include <stdio.h>
int hiss_apple_mlkem_example_status(void);
int hiss_apple_mldsa_example_status(void);
int main(void) {
  printf("mlkem status=%d\n", hiss_apple_mlkem_example_status());
  printf("mldsa status=%d\n", hiss_apple_mldsa_example_status());
  return 0;
}
