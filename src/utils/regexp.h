#ifndef REGEXP_H_INCLUDED
#define REGEXP_H_INCLUDED

#include <initializer_list>
#include <memory>
#include <string>
#include <vector>

enum class CompiledRegexMode {
    Search,
    FullMatch,
    Replace,
};

class CompiledRegex
{
public:
    CompiledRegex(const std::string &pattern, CompiledRegexMode mode);
    ~CompiledRegex();

    CompiledRegex(CompiledRegex &&) noexcept;
    CompiledRegex &operator=(CompiledRegex &&) noexcept;
    CompiledRegex(const CompiledRegex &) = delete;
    CompiledRegex &operator=(const CompiledRegex &) = delete;

    bool valid() const noexcept;
    bool matches(const std::string &subject);
    bool extract(const std::string &subject, std::initializer_list<std::string *> outputs);
    std::string replace(const std::string &subject,
                        const std::string &replacement,
                        bool global = true);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

bool regValid(const std::string &reg);
bool regFind(const std::string &src, const std::string &match);
std::string regReplace(const std::string &src, const std::string &match, const std::string &rep, bool global = true, bool multiline = true);
bool regMatch(const std::string &src, const std::string &match);
// Slot zero is the entire match. A null output skips a capture.
bool regExtract(const std::string &src, const std::string &pattern,
                std::initializer_list<std::string *> outputs);
std::vector<std::string> regGetAllMatch(const std::string &src, const std::string &match, bool group_only = false);
std::string regTrim(const std::string &src);

#endif // REGEXP_H_INCLUDED
