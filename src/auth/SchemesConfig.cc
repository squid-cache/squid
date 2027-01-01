/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

/* DEBUG: section 28    Access Control */

#include "squid.h"
#include "auth/Config.h"
#include "fatal.h"
#include "parser/Tokenizer.h"

#include <algorithm>

static void
addUnique(const SBuf &scheme, std::vector<SBuf> &vec)
{
    static const SBuf all("ALL");
    if (scheme == all) {
        for (const auto config: Auth::TheConfig.schemes)
            addUnique(SBuf(config->type()), vec);
    } else if (std::find(vec.begin(), vec.end(), scheme) == vec.end())
        vec.push_back(scheme);
}

void
Auth::SchemesConfig::expand()
{
    std::vector<SBuf> expanded;
    Parser::Tokenizer t(schemes);
    SBuf scheme;

    // comma separated list of HTTP Authentication schemes
    do {
        if (quoted)
            t.skipAll(CharacterSet::SP);
        if (t.prefix(scheme, CharacterSet::TCHAR)) {
            addUnique(scheme, expanded);
            if (quoted)
                t.skipAll(CharacterSet::SP);
        }
    } while (t.skip(','));
    t.skipAllTrailing(CharacterSet::SP + CharacterSet::HTAB);
    if (!t.atEnd()) {
        debugs(28, DBG_IMPORTANT, "ERROR: unknown Authentication scheme(s): " << t.remaining());
    }

    authConfigs.clear();
    transform(expanded.begin(), expanded.end(),
    back_inserter(authConfigs), [](SBuf &s) {
        return Auth::SchemeConfig::GetParsed(s.c_str());
    });
}

