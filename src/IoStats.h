/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_IOSTATS_H
#define SQUID_SRC_IOSTATS_H

#include <cstddef>

/// IO statistics. Currently a POD.
class IoStats
{
public:
    static const int histSize=16;

    /// The histogram bin of a read of the given size: bin i counts the reads
    /// of 2^(i-1)+1 to 2^i bytes. The last bin also counts all larger reads.
    static int ReadBin(std::size_t size) {
        int bin = 0;
        for (auto len = size ? size - 1 : 0; len && bin < histSize - 1; ++bin)
            len >>= 1;
        return bin;
    }

    struct {
        int reads;
        int reads_deferred;
        int read_hist[histSize];
        int writes;
        int write_hist[histSize];
    }
    Http, Ftp;
};

#endif /* SQUID_SRC_IOSTATS_H */

