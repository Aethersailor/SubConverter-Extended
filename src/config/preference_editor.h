#ifndef PREFERENCE_EDITOR_H_INCLUDED
#define PREFERENCE_EDITOR_H_INCLUDED

#include <map>
#include <string>

namespace preference_editor {

using Values = std::map<std::string, std::string>;

struct Document {
    Values values;
    bool debug_forced = false;
};

Document read(const std::string &content, const std::string &extension);
std::string patch(const std::string &content, const std::string &extension,
                  const Values &changes);

} // namespace preference_editor

#endif
