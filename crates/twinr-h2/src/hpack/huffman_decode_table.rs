#![expect(
    clippy::unreadable_literal,
    reason = "codes match RFC 7541 Appendix B digit for digit, so they can be checked against it"
)]

pub(super) const CANONICAL_ORDER: [u16; 257] = [
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57,
    61, 65, 95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71,
    72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118, 119,
    120, 121, 122, 38, 42, 44, 59, 88, 90, 33, 34, 40, 41, 63, 39, 43, 124, 35, 62, 0, 36, 64, 91,
    93, 126, 94, 125, 60, 96, 123, 92, 195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161,
    167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156,
    160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233, 1,
    135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174,
    175, 180, 182, 183, 188, 191, 197, 231, 239, 9, 142, 144, 145, 148, 159, 171, 206, 215, 225,
    236, 237, 199, 207, 234, 235, 192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242,
    243, 255, 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252,
    253, 254, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 127, 220, 249, 10, 13, 22, 256,
];

pub(super) struct CodesOfLength {
    pub(super) first_code: u32,
    pub(super) canonical_start: u16,
    pub(super) count: u16,
}

pub(super) const BY_LENGTH: [CodesOfLength; 31] = [
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 10,
    },
    CodesOfLength {
        first_code: 0x14,
        canonical_start: 10,
        count: 26,
    },
    CodesOfLength {
        first_code: 0x5c,
        canonical_start: 36,
        count: 32,
    },
    CodesOfLength {
        first_code: 0xf8,
        canonical_start: 68,
        count: 6,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x3f8,
        canonical_start: 74,
        count: 5,
    },
    CodesOfLength {
        first_code: 0x7fa,
        canonical_start: 79,
        count: 3,
    },
    CodesOfLength {
        first_code: 0xffa,
        canonical_start: 82,
        count: 2,
    },
    CodesOfLength {
        first_code: 0x1ff8,
        canonical_start: 84,
        count: 6,
    },
    CodesOfLength {
        first_code: 0x3ffc,
        canonical_start: 90,
        count: 2,
    },
    CodesOfLength {
        first_code: 0x7ffc,
        canonical_start: 92,
        count: 3,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x7fff0,
        canonical_start: 95,
        count: 3,
    },
    CodesOfLength {
        first_code: 0xfffe6,
        canonical_start: 98,
        count: 8,
    },
    CodesOfLength {
        first_code: 0x1fffdc,
        canonical_start: 106,
        count: 13,
    },
    CodesOfLength {
        first_code: 0x3fffd2,
        canonical_start: 119,
        count: 26,
    },
    CodesOfLength {
        first_code: 0x7fffd8,
        canonical_start: 145,
        count: 29,
    },
    CodesOfLength {
        first_code: 0xffffea,
        canonical_start: 174,
        count: 12,
    },
    CodesOfLength {
        first_code: 0x1ffffec,
        canonical_start: 186,
        count: 4,
    },
    CodesOfLength {
        first_code: 0x3ffffe0,
        canonical_start: 190,
        count: 15,
    },
    CodesOfLength {
        first_code: 0x7ffffde,
        canonical_start: 205,
        count: 19,
    },
    CodesOfLength {
        first_code: 0xfffffe2,
        canonical_start: 224,
        count: 29,
    },
    CodesOfLength {
        first_code: 0x0,
        canonical_start: 0,
        count: 0,
    },
    CodesOfLength {
        first_code: 0x3ffffffc,
        canonical_start: 253,
        count: 4,
    },
];
