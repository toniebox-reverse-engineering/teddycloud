#include <assert.h>

#include "core/crypto.h"
#include "mpi/mpi.h"
#include "rand.h"
#include "tests.h"

/* mpi_prime.c takes the witnesses of Miller-Rabin from the PRNG of the server, any numbers do for the test */
static error_t test_prng_generate(void *context, uint8_t *output, size_t length)
{
    uint32_t *state = context;
    for (size_t i = 0; i < length; i++)
    {
        *state = *state * 1103515245 + 12345;
        output[i] = (uint8_t)(*state >> 16);
    }
    return NO_ERROR;
}

const PrngAlgo *rand_get_algo()
{
    static const PrngAlgo algo = {.name = "test", .generate = test_prng_generate};
    return &algo;
}

void *rand_get_context()
{
    static uint32_t state = 1;
    return &state;
}

/* checks (2^exponent - 1) * factor + offset */
static error_t check(uint_t exponent, mpi_sword_t factor, mpi_sword_t offset)
{
    Mpi n;
    mpiInit(&n);
    assert(mpiSetBitValue(&n, exponent, 1) == NO_ERROR);
    assert(mpiSubInt(&n, &n, 1) == NO_ERROR);
    assert(mpiMulInt(&n, &n, factor) == NO_ERROR);
    assert(mpiAddInt(&n, &n, offset) == NO_ERROR);
    error_t error = mpiCheckProbablePrime(&n);
    mpiFree(&n);
    return error;
}

void test_mpi_prime(void)
{
    /* Mersenne primes, so none of the small numbers may be taken for a factor */
    assert(check(107, 1, 0) == NO_ERROR);
    assert(check(127, 1, 0) == NO_ERROR);
    assert(check(521, 1, 0) == NO_ERROR);
    assert(check(1279, 1, 0) == NO_ERROR);
    assert(check(2203, 1, 0) == NO_ERROR);

    /* small factors: the first one, the last one below the limit and the first one above it */
    assert(check(521, 3, 0) == ERROR_INVALID_VALUE);
    assert(check(521, 1999, 0) == ERROR_INVALID_VALUE);
    assert(check(521, 2003, 0) == ERROR_INVALID_VALUE);
    assert(check(521, 1, 1) == ERROR_INVALID_VALUE); /* even */
    assert(check(521, 1, -1) == ERROR_INVALID_VALUE);

    /* composite Mersenne numbers without a small factor, only Miller-Rabin finds them */
    assert(check(101, 1, 0) == ERROR_INVALID_VALUE);
    assert(check(523, 1, 0) == ERROR_INVALID_VALUE);

    assert(check(61, 1, 0) == ERROR_INVALID_LENGTH);
}
