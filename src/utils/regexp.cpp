#include <string>
#include <utility>
#include <memory>

#include <jpcre2.hpp>
using jp = jpcre2::select<char>;

#include "regexp.h"

struct CompiledRegex::Impl
{
    jp::Regex regex;
    bool valid = false;
};

CompiledRegex::CompiledRegex(const std::string &pattern, CompiledRegexMode mode)
    : impl_(std::make_unique<Impl>())
{
    if(mode == CompiledRegexMode::FullMatch)
    {
        impl_->regex.setPattern(pattern).addModifier("m").addPcre2Option(
            PCRE2_ANCHORED | PCRE2_ENDANCHORED | PCRE2_UTF).compile();
    }
    else if(mode == CompiledRegexMode::Replace)
    {
        impl_->regex.setPattern(pattern).addModifier("m").addPcre2Option(
            PCRE2_UTF | PCRE2_MULTILINE | PCRE2_ALT_BSUX).compile();
    }
    else
    {
        impl_->regex.setPattern(pattern).addModifier("m").addPcre2Option(
            PCRE2_UTF | PCRE2_ALT_BSUX).compile();
    }
    impl_->valid = !!impl_->regex;
}

CompiledRegex::~CompiledRegex() = default;
CompiledRegex::CompiledRegex(CompiledRegex &&) noexcept = default;
CompiledRegex &CompiledRegex::operator=(CompiledRegex &&) noexcept = default;

bool CompiledRegex::valid() const noexcept
{
    return impl_ && impl_->valid;
}

bool CompiledRegex::matches(const std::string &subject)
{
    return valid() && impl_->regex.match(&subject);
}

std::string CompiledRegex::replace(const std::string &subject,
                                   const std::string &replacement,
                                   bool global)
{
    if(!valid())
        return subject;
    return impl_->regex.replace(subject, replacement, global ? "gEx" : "Ex");
}

bool regMatch(const std::string &src, const std::string &match)
{
    jp::Regex reg;
    reg.setPattern(match).addModifier("m").addPcre2Option(PCRE2_ANCHORED|PCRE2_ENDANCHORED|PCRE2_UTF).compile();
    if(!reg)
        return false;
    return reg.match(&src);
}

bool regFind(const std::string &src, const std::string &match)
{
    jp::Regex reg;
    reg.setPattern(match).addModifier("m").addPcre2Option(PCRE2_UTF|PCRE2_ALT_BSUX).compile();
    if(!reg)
        return false;
    return reg.match(&src);
}

std::string regReplace(const std::string &src, const std::string &match, const std::string &rep, bool global, bool multiline)
{
    jp::Regex reg;
    reg.setPattern(match).addModifier(multiline ? "m" : "").addPcre2Option(PCRE2_UTF|PCRE2_MULTILINE|PCRE2_ALT_BSUX).compile();
    if(!reg)
        return src;
    return reg.replace(src, rep, global ? "gEx" : "Ex");
}

bool regValid(const std::string &reg)
{
    jp::Regex r;
    r.setPattern(reg).addPcre2Option(PCRE2_UTF|PCRE2_ALT_BSUX).compile();
    return !!r;
}

namespace {

jp::VecNum captures(const std::string &src, jp::Regex &regex, bool all)
{
    jp::VecNum matches;
    if(regex)
    {
        jp::RegexMatch search;
        search.setRegexObject(&regex).setSubject(&src).setNumberedSubstringVector(&matches);
        if(all)
            search.addModifier("g");
        search.match();
    }
    return matches;
}

} // namespace

bool regExtract(const std::string &src, const std::string &pattern,
                std::initializer_list<std::string *> outputs)
{
    return CompiledRegex(pattern, CompiledRegexMode::Search).extract(src, outputs);
}

bool CompiledRegex::extract(const std::string &subject, std::initializer_list<std::string *> outputs)
{
    if(!valid())
        return false;
    auto matches = captures(subject, impl_->regex, false);
    if(matches.empty())
        return false;
    auto &groups = matches.front();
    size_t index = 0;
    for(auto *output : outputs)
    {
        if(index == groups.size())
            break;
        if(output)
            *output = std::move(groups[index]);
        ++index;
    }
    return true;
}

std::vector<std::string> regGetAllMatch(const std::string &src, const std::string &pattern, bool group_only)
{
    jp::Regex regex;
    regex.setPattern(pattern).addModifier("m").addPcre2Option(PCRE2_UTF | PCRE2_ALT_BSUX).compile();
    auto matches = captures(src, regex, true);
    std::vector<std::string> result;
    for(auto &groups : matches)
        for(size_t index = group_only ? 1 : 0; index < groups.size(); ++index)
            result.emplace_back(std::move(groups[index]));
    return result;
}

std::string regTrim(const std::string &src)
{
    return regReplace(src, R"(^\s*([\s\S]*)\s*$)", "$1", false, false);
}
