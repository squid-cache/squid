/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#include "squid.h"
#include "http/Tokenizer.h"
#include "SquidConfig.h"

static int
ErrorLevel()
{
    return Config.onoff.relaxed_header_parser < 0 ? DBG_IMPORTANT : 5;
}

const CharacterSet &
Http::Tokenizer::RelaxedDelimiterCharacters()
{
    // RFC 7230 section 3.5
    // tolerant parser MAY accept any of SP, HTAB, VT (%x0B), FF (%x0C),
    // or bare CR as whitespace between request-line fields
    static const CharacterSet RelaxedDels =
        (CharacterSet::SP +
         CharacterSet::HTAB +
         CharacterSet("VT,FF","\x0B\x0C") +
         CharacterSet::CR).rename("relaxed-WSP");

    return RelaxedDels;
}

const CharacterSet &
Http::Tokenizer::WhitespaceCharacters()
{
    return Config.onoff.relaxed_header_parser ?
           RelaxedDelimiterCharacters() : CharacterSet::WSP;
}

const CharacterSet &
Http::Tokenizer::DelimiterCharacters()
{
    return Config.onoff.relaxed_header_parser ?
           RelaxedDelimiterCharacters() : CharacterSet::SP;
}

void
Http::Tokenizer::skipBws(const char *description, const CharacterSet &bwsChars)
{
    /*
     * RFC 9110 section 5.6.3 :
     *  A recipient MUST parse for such bad whitespace and
     *  remove it before interpreting the protocol element.
     *
     *  Any content known to be defined as BWS MAY be removed
     *  before interpreting it or forwarding the message
     *  downstream.
     */
    const auto count = skipAll(bwsChars);

    if (atEnd())
        throw InsufficientInput(); // even if count is positive

    if (count) {
        // Generating BWS is a MUST-level violation for the sender, so warn about it as needed.
        debugs(33, ErrorLevel(), description << ", found " << count << " BWS octets");
    }
    // else we successfully "parsed" an empty BWS sequence

    // success: no more BWS characters expected
}
