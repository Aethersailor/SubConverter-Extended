#ifndef INI_READER_H_INCLUDED
#define INI_READER_H_INCLUDED

#include <string>
#include <map>
#include <vector>
#include <numeric>
#include <algorithm>
#include <limits>
#include <sstream>
#include <utility>

#include "utils/bounded_output.h"
#include "utils/codepage.h"
#include "utils/file.h"
#include "utils/string.h"

enum
{
    INIREADER_EXCEPTION_EMPTY = -5,
    INIREADER_EXCEPTION_DUPLICATE,
    INIREADER_EXCEPTION_OUTOFBOUND,
    INIREADER_EXCEPTION_NOTEXIST,
    INIREADER_EXCEPTION_NOTPARSED,
    INIREADER_EXCEPTION_NONE
};

class INIReader
{
    using ini_data_struct = std::map<std::string, std::multimap<std::string, std::string>>;
    using string_multimap = std::multimap<std::string, std::string>;
    using string_array = std::vector<std::string>;
    /**
    *  @brief A simple INI reader which utilize map and vector
    *  to store sections and items, allowing access in logarithmic time.
    */
private:
    /**
    *  @brief Internal parsed flag.
    */
    bool parsed = false;
    bool has_content = false;
    std::string current_section;
    ini_data_struct ini_content;
    string_array exclude_sections, include_sections, direct_save_sections;
    string_array section_order;

    std::string isolated_items_section;

    //error flags
    int last_error = INIREADER_EXCEPTION_NONE;
    unsigned int last_error_index = 0;

    inline int save_error_and_return(int x)
    {
        last_error = x;
        return last_error;
    }

    inline bool chk_ignore(const std::string &section)
    {
        bool excluded = false, included = false;
        excluded = std::find(exclude_sections.begin(), exclude_sections.end(), section) != exclude_sections.end();
        if(!include_sections.empty())
            included = std::find(include_sections.begin(), include_sections.end(), section) != include_sections.end();
        else
            included = true;

        return excluded || !included;
    }

    inline bool chk_direct_save(const std::string &section)
    {
        return std::find(direct_save_sections.cbegin(), direct_save_sections.cend(), section) != direct_save_sections.cend();
    }

    static bool is_comment(const std::string &line)
    {
        return line.starts_with(';') || line.starts_with('#') || line.starts_with("//");
    }

    inline std::string get_err_str(int error)
    {
        switch(error)
        {
        case INIREADER_EXCEPTION_EMPTY:
            return "Empty document";
        case INIREADER_EXCEPTION_DUPLICATE:
            return "Duplicate section";
        case INIREADER_EXCEPTION_NOTEXIST:
            return "Target does not exist";
        case INIREADER_EXCEPTION_OUTOFBOUND:
            return "Item exists outside of any section";
        case INIREADER_EXCEPTION_NOTPARSED:
            return "parse error";
        default:
            return "Undefined";
        }
    }

    bool store_section(const std::string &section, string_multimap &items,
                       string_array &read_sections, bool allow_duplicate)
    {
        if(section.empty() || (!keep_empty_section && items.empty()))
            return true;

        auto [it, inserted] = ini_content.try_emplace(section, std::move(items));
        if(inserted)
        {
            section_order.emplace_back(section);
            if(!include_sections.empty() && !it->second.empty())
                read_sections.emplace_back(section);
        }
        else
        {
            if(!allow_duplicate && !it->second.empty())
                return false;
            it->second.merge(items);
        }
        return true;
    }

    const std::string *find_item(const std::string &section, const std::string &itemName,
                                 bool prefix = false) const
    {
        const auto it = ini_content.find(section);
        if(it == ini_content.end())
            return nullptr;

        const auto &items = it->second;
        const auto item = items.lower_bound(itemName);
        if(item == items.end())
            return nullptr;
        const bool matches = prefix ? item->first.starts_with(itemName) : item->first == itemName;
        return matches ? &item->second : nullptr;
    }

    void write_to(auto &content) const
    {
        std::string escaped;
        for(const auto &name : section_order)
        {
            content.append("[");
            content.append(name);
            content.append("]\n");
            const auto &section = ini_content.at(name);
            for(const auto &[key, value] : section)
            {
                if(key != "{NONAME}")
                {
                    content.append(key);
                    content.append("=");
                }
                if(value.find_first_of("\n\r\t") == std::string::npos)
                    content.append(value);
                else
                {
                    escaped = value;
                    processEscapeCharReverse(escaped);
                    content.append(escaped);
                }
                content.append("\n");
            }
            if(section.empty() || !section.rbegin()->second.empty())
                content.append("\n");
        }
    }

public:
    /**
    *  @brief set this flag to true to do a UTF8-To-GBK conversion before parsing data. Only useful in Windows.
    */
    bool do_utf8_to_gbk = false;

    /**
    *  @brief set this flag to true so any line within the section will be stored even it doesn't follow the "name=value" format.
    * These lines will store as the name "{NONAME}".
    */
    bool store_any_line = false;

    /**
    *  @brief Save isolated items before any section definitions.
    */
    bool store_isolated_line = false;

    /**
    *  @brief Allow a section title to appear multiple times.
    */
    bool allow_dup_section_titles = false;

    /**
    *  @brief Keep an empty section while parsing.
    */
    bool keep_empty_section = true;

    /**
    *  @brief Initialize the reader.
    */
    INIReader()
    {
        parsed = false;
    }

    /**
    *  @brief parse a file during initialization.
    */
    explicit INIReader(const std::string &filePath)
    {
        parsed = false;
        parse_file(filePath);
    }

    ~INIReader() = default;

    INIReader& operator=(const INIReader& src)
    {
        //copy contents
        ini_content = src.ini_content;
        //copy status
        parsed = src.parsed;
        has_content = src.has_content;
        current_section = src.current_section;
        exclude_sections = src.exclude_sections;
        include_sections = src.include_sections;
        section_order = src.section_order;
        isolated_items_section = src.isolated_items_section;
        //copy preferences
        do_utf8_to_gbk = src.do_utf8_to_gbk;
        store_any_line = src.store_any_line;
        store_isolated_line = src.store_isolated_line;
        allow_dup_section_titles = src.allow_dup_section_titles;
        keep_empty_section = src.keep_empty_section;
        return *this;
    }

    INIReader(const INIReader &src) = default;

    std::string get_last_error()
    {
        if(parsed)
            return get_err_str(last_error);
        else
            return "line " + std::to_string(last_error_index) + ": " + get_err_str(last_error);
    }

    /**
    *  @brief Exclude a section with the given name.
    */
    void exclude_section(const std::string &section)
    {
        exclude_sections.emplace_back(section);
    }

    /**
    *  @brief Include a section with the given name.
    */
    void include_section(const std::string &section)
    {
        include_sections.emplace_back(section);
    }

    /**
    *  @brief Add a section to the direct-save sections list.
    */
    void add_direct_save_section(const std::string &section)
    {
        direct_save_sections.emplace_back(section);
    }

    /**
    *  @brief set isolated items to given section.
    */
    void set_isolated_items_section(const std::string &section)
    {
        isolated_items_section = section;
    }

    /**
    *  @brief parse INI content into mapped data structure.
    * If exclude sections are set, these sections will not be stored.
    * If include sections are set, only these sections will be stored.
    */
    int parse(std::string content) //parse content into mapped data
    {
        if(content.empty()) //empty content
            return save_error_and_return(INIREADER_EXCEPTION_EMPTY);

        //remove UTF-8 BOM
        if(content.compare(0, 3, "\xEF\xBB\xBF") == 0)
            content.erase(0, 3);

        bool inExcludedSection = false, inDirectSaveSection = false, inIsolatedSection = false;
        std::string strLine, curSection;
        string_multimap itemGroup;
        string_array read_sections;
        char delimiter = getLineBreak(content);

        erase_all(); //first erase all data
        if(do_utf8_to_gbk && isStrUTF8(content))
            content = utf8ToACP(content); //do conversion if flag is set

        if(store_isolated_line && !isolated_items_section.empty())
        {
            curSection = isolated_items_section; //items before any section define will be store in this section
            //check this section first
            inExcludedSection = chk_ignore(curSection); //check if this section is excluded
            inDirectSaveSection = chk_direct_save(curSection); //check if this section requires direct-save
            inIsolatedSection = true;
        }
        std::istringstream strStrm(std::move(content));
        last_error_index = 0; //reset error index
        while(getline(strStrm, strLine, delimiter)) //get one line of content
        {
            last_error_index++;
            strLine = trimWhitespace(strLine);
            if(!inDirectSaveSection && (strLine.empty() || is_comment(strLine)))
                continue;
            // Classify indented comments without changing how the parser
            // handles assignments or raw lines in other INI consumers.
            if(!has_content)
                has_content = inDirectSaveSection || !is_comment(trimWhitespace(strLine, true, false));
            processEscapeChar(strLine);
            const auto pos_equal = strLine.find('=');
            if(strLine.starts_with('[') && strLine.ends_with(']'))
            {
                auto thisSection = strLine.substr(1, strLine.size() - 2);
                // An explicit first section of the same name replaces the isolated preamble.
                if((!inIsolatedSection || curSection != thisSection) &&
                   !store_section(curSection, itemGroup, read_sections, allow_dup_section_titles))
                    return save_error_and_return(INIREADER_EXCEPTION_DUPLICATE);
                inIsolatedSection = false;
                itemGroup.clear();
                curSection = std::move(thisSection);
                inExcludedSection = chk_ignore(curSection);
                inDirectSaveSection = chk_direct_save(curSection);
            }
            else if(((store_any_line && pos_equal == std::string::npos) || inDirectSaveSection) && !inExcludedSection && !curSection.empty()) //store a line without name
            {
                itemGroup.emplace("{NONAME}", std::move(strLine));
            }
            else if(pos_equal != std::string::npos) //is an item
            {
                if(inExcludedSection) //this section is excluded
                    continue;
                if(curSection.empty()) //not in any section
                    return save_error_and_return(INIREADER_EXCEPTION_OUTOFBOUND);
                const auto pos_value = strLine.find_first_not_of(' ', pos_equal + 1);
                itemGroup.emplace(trim(strLine.substr(0, pos_equal)),
                                  pos_value == std::string::npos ? std::string() : strLine.substr(pos_value));
            }
            if(!include_sections.empty() && include_sections == read_sections) //all included sections has been read
                break; //exit now
        }
        if(!store_section(curSection, itemGroup, read_sections,
                          allow_dup_section_titles || curSection == isolated_items_section))
            return save_error_and_return(INIREADER_EXCEPTION_DUPLICATE);
        parsed = true;
        return save_error_and_return(INIREADER_EXCEPTION_NONE); //all done
    }

    /**
    *  @brief parse an INI file into mapped data structure.
    */
    int parse_file(const std::string &filePath)
    {
        if(!fileExist(filePath))
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);
        return parse(fileGet(filePath));
    }

    /**
    *  @brief Check whether a section exist.
    */
    bool section_exist(const std::string &section)
    {
        return ini_content.find(section) != ini_content.end();
    }

    /**
    *  @brief Count of sections in the whole INI.
    */
    unsigned int section_count()
    {
        return ini_content.size();
    }

    bool comments_only() const
    {
        return parsed && !has_content;
    }

    /**
    *  @brief Return all section names inside INI.
    */
    string_array get_section_names()
    {
        return section_order;
    }

    /**
    *  @brief Enter an existing section with the given name.
    */
    int enter_section(const std::string &section)
    {
        if(!section_exist(section))
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);
        current_section = section;
        return save_error_and_return(INIREADER_EXCEPTION_NONE);
    }

    /**
    *  @brief set current section.
    */
    void set_current_section(const std::string &section)
    {
        current_section = section;
    }

    /**
    *  @brief Check whether an item exist in the given section. Return false if the section does not exist.
    */
    bool item_exist(const std::string &section, const std::string &itemName)
    {
        return find_item(section, itemName) != nullptr;
    }

    /**
    *  @brief Check whether an item exist in current section. Return false if the section does not exist.
    */
    bool item_exist(const std::string &itemName)
    {
        return !current_section.empty() && item_exist(current_section, itemName);
    }

    /**
    *  @brief Check whether an item with the given name prefix exist in the given section. Return false if the section does not exist.
    */
    bool item_prefix_exists(const std::string &section, const std::string &itemName)
    {
        return find_item(section, itemName, true) != nullptr;
    }

    /**
    *  @brief Check whether an item with the given name prefix exist in current section. Return false if the section does not exist.
    */
    bool item_prefix_exist(const std::string &itemName)
    {
        return !current_section.empty() && item_prefix_exists(current_section, itemName);
    }

    /**
    *  @brief Count of items in the given section. Return 0 if the section does not exist.
    */
    unsigned int item_count(const std::string &section)
    {
        if(!parsed || !section_exist(section))
            return save_error_and_return(INIREADER_EXCEPTION_NOTPARSED);

        return ini_content.at(section).size();
    }

    /**
    *  @brief erase all data from the data structure and reset parser status.
    */
    void erase_all()
    {
        ini_content.clear();
        section_order.clear();
        section_order.shrink_to_fit();
        parsed = false;
        has_content = false;
    }

    const string_multimap *section_items(const std::string &section) const
    {
        const auto it = ini_content.find(section);
        return parsed && it != ini_content.end() ? &it->second : nullptr;
    }

    /**
    *  @brief Retrieve all items in the given section.
    */
    int get_items(const std::string &section, string_multimap &data)
    {
        const auto *section_ref = section_items(section);
        if(!section_ref)
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);

        data = *section_ref;
        return save_error_and_return(INIREADER_EXCEPTION_NONE);
    }

    /**
    *  @brief Retrieve all items in current section.
    */
    int get_items(string_multimap &data)
    {
        return !current_section.empty() ? get_items(current_section, data) : -1;
    }

    /**
    * @brief Retrieve item(s) with the same name prefix in the given section.
    */
    int get_all(const std::string &section, const std::string &itemName, string_array &results) //retrieve item(s) with the same itemName prefix
    {
        if(!parsed)
            return save_error_and_return(INIREADER_EXCEPTION_NOTPARSED);

        const auto *section_ref = section_items(section);
        if(!section_ref)
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);

        const auto &items = *section_ref;
        for(auto it = items.lower_bound(itemName); it != items.end() && it->first.starts_with(itemName); ++it)
            results.emplace_back(it->second);

        return save_error_and_return(INIREADER_EXCEPTION_NONE);
    }

    /**
    * @brief Retrieve item(s) with the same name prefix in current section.
    */
    int get_all(const std::string &itemName, string_array &results)
    {
        return !current_section.empty() ? get_all(current_section, itemName, results) : -1;
    }

    /**
    * @brief Retrieve one item with the exact same name in the given section.
    */
    std::string get(const std::string &section, const std::string &itemName) //retrieve one item with the exact same itemName
    {
        const auto *value = parsed ? find_item(section, itemName) : nullptr;
        return value ? *value : std::string();
    }

    /**
    * @brief Retrieve one item with the exact same name in current section.
    */
    std::string get(const std::string &itemName)
    {
        return !current_section.empty() ? get(current_section, itemName) : "";
    }

    /**
    * @brief Retrieve one item with the exact same name in the given section, if exist.
    */
    int get_if_exist(const std::string &section, const std::string &itemName, std::string &target) //retrieve one item with the exact same itemName
    {
        if(!parsed)
            return save_error_and_return(INIREADER_EXCEPTION_NOTPARSED);

        if(const auto *value = find_item(section, itemName))
        {
            target = *value;
            return save_error_and_return(INIREADER_EXCEPTION_NONE);
        }

        return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);
    }

    /**
    * @brief Retrieve one item with the exact same name in current section, if exist.
    */
    int get_if_exist(const std::string &itemName, std::string &target)
    {
        return !current_section.empty() ? get_if_exist(current_section, itemName, target) : INIREADER_EXCEPTION_NOTEXIST;
    }

    /**
    * @brief Retrieve one boolean item value with the exact same name in the given section.
    */
    bool get_bool(const std::string &section, const std::string &itemName)
    {
        return get(section, itemName) == "true";
    }

    /**
    * @brief Retrieve one boolean item value with the exact same name in current section.
    */
    bool get_bool(const std::string &itemName)
    {
        return !current_section.empty() && get(current_section, itemName) == "true";
    }

    /**
    * @brief Retrieve one boolean item value with the exact same name in the given section.
    */
    int get_bool_if_exist(const std::string &section, const std::string &itemName, bool &target)
    {
        std::string result;
        int retVal = get_if_exist(section, itemName, result);
        if(retVal != INIREADER_EXCEPTION_NONE)
            return retVal;
        if(!result.empty())
            target = result == "true";
        return INIREADER_EXCEPTION_NONE;
    }

    /**
    * @brief Retrieve one boolean item value with the exact same name in current section.
    */
    int get_bool_if_exist(const std::string &itemName, bool &target)
    {
        return !current_section.empty() ? get_bool_if_exist(current_section, itemName, target) : INIREADER_EXCEPTION_NOTEXIST;
    }

    /**
    * @brief Retrieve one number item value with the exact same name in the given section.
    */
    template <typename T> int get_number_if_exist(const std::string &section, const std::string &itemName, T &target)
    {
        std::string result;
        int retVal = get_if_exist(section, itemName, result);
        if(retVal != INIREADER_EXCEPTION_NONE)
            return retVal;
        if(!result.empty())
            target = to_number<T>(result, target);
        return INIREADER_EXCEPTION_NONE;
    }

    /**
    * @brief Retrieve one number item value with the exact same name in current section.
    */
    template <typename T> int get_number_if_exist(const std::string &itemName, T &target)
    {
        return !current_section.empty() ? get_number_if_exist(current_section, itemName, target) : INIREADER_EXCEPTION_NOTEXIST;
    }

    /**
    * @brief Retrieve one integer item value with the exact same name in the given section.
    */
    int get_int_if_exist(const std::string &section, const std::string &itemName, int &target)
    {
        return get_number_if_exist<int>(section, itemName, target);
    }

    /**
    * @brief Retrieve one integer item value with the exact same name in current section.
    */
    int get_int_if_exist(const std::string &itemName, int &target)
    {
        return get_number_if_exist<int>(itemName, target);
    }

    /**
    * @brief Retrieve one integer item value with the exact same name in the given section.
    */
    int get_int(const std::string &section, const std::string &itemName)
    {
        return to_int(get(section, itemName), 0);
    }

    /**
    * @brief Retrieve one integer item value with the exact same name in current section.
    */
    int get_int(const std::string &itemName)
    {
        return get_int(current_section, itemName);
    }

    /**
    * @brief Retrieve the first item matching the given prefix in the section.
    */
    std::string get_first(const std::string &section, const std::string &itemName) //return the first item value found in section
    {
        const auto *value = parsed ? find_item(section, itemName, true) : nullptr;
        return value ? *value : std::string();
    }

    /**
    * @brief Retrieve the first item found in current section.
    */
    std::string get_first(const std::string &itemName)
    {
        return !current_section.empty() ? get_first(current_section, itemName) : "";
    }

    /**
    * @brief Retrieve a string style array with specific separator and write into integer array.
    */
    template <typename T, size_t N> void get_int_array(const std::string &section, const std::string &itemName, const std::string &separator, T& Array)
    {
        unsigned int index, UBound = sizeof(Array[0]) / sizeof(Array);
        string_array vArray = split(get(section, itemName), separator);
        for(index = 0; index < vArray.size() && index < UBound; index++)
            Array[index] = stoi(vArray[index]);
        for(; index < UBound; index++)
            Array[index] = 0;
    }

    /**
    * @brief Retrieve a string style array with specific separator and write into integer array.
    */
    template <typename T> void get_int_array(const std::string &itemName, const std::string &separator, T& Array)
    {
        if(!current_section.empty())
            get_int_array(current_section, itemName, separator, Array);
    }

    /**
    *  @brief Add a std::string value with given values.
    */
    int set(const std::string &section, std::string itemName, std::string itemVal)
    {
        if(section.empty())
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);

        parsed = true;
        auto [it, inserted] = ini_content.try_emplace(section);
        if(inserted)
            section_order.emplace_back(section);
        it->second.emplace(std::move(itemName), std::move(itemVal));

        return save_error_and_return(INIREADER_EXCEPTION_NONE);
    }

    /**
    *  @brief Add a string value with given values.
    */
    int set(std::string itemName, std::string itemVal)
    {
        if(current_section.empty())
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);
        return set(current_section, std::move(itemName), std::move(itemVal));
    }

    /**
    *  @brief Add a boolean value with given values.
    */
    int set_bool(const std::string &section, std::string itemName, bool itemVal)
    {
        return set(section, std::move(itemName), itemVal ? "true" : "false");
    }

    /**
    *  @brief Add a boolean value with given values.
    */
    int set_bool(std::string itemName, bool itemVal)
    {
        return set_bool(current_section, std::move(itemName), itemVal);
    }

    /**
    *  @brief Add a double value with given values.
    */
    int set_double(const std::string &section, std::string itemName, double itemVal)
    {
        return set(section, std::move(itemName), std::to_string(itemVal));
    }

    /**
    *  @brief Add a double value with given values.
    */
    int set_double(std::string itemName, double itemVal)
    {
        return set_double(current_section, std::move(itemName), itemVal);
    }

    /**
    *  @brief Add a long value with given values.
    */
    int set_long(const std::string &section, std::string itemName, long itemVal)
    {
        return set(section, std::move(itemName), std::to_string(itemVal));
    }

    /**
    *  @brief Add a long value with given values.
    */
    int set_long(std::string itemName, long itemVal)
    {
        return set_long(current_section, std::move(itemName), itemVal);
    }

    /**
    *  @brief Add an array with the given separator.
    */
    template <typename T> int set_array(const std::string &section, std::string itemName, const std::string &separator, T &Array)
    {
        std::string data;
        data = std::accumulate(std::begin(Array), std::end(Array), std::string(), [&](auto a, auto b) { return std::move(a) + std::to_string(b) + separator; });
        data.erase(data.size() - 1);
        return set(section, std::move(itemName), data);
    }

    /**
    *  @brief Add an array with the given separator.
    */
    template <typename T> int set_array(std::string itemName, const std::string &separator, T &Array)
    {
        return !current_section.empty() ? set_array(current_section, std::move(itemName), separator, Array) : -1;
    }

    /**
    *  @brief Rename an existing section.
    */
    int rename_section(const std::string &oldName, const std::string& newName)
    {
        if(!section_exist(oldName) || section_exist(newName))
            return save_error_and_return(INIREADER_EXCEPTION_DUPLICATE);
        auto nodeHandler = ini_content.extract(oldName);
        nodeHandler.key() = newName;
        ini_content.insert(std::move(nodeHandler));
        std::replace(section_order.begin(), section_order.end(), oldName, newName);
        return save_error_and_return(INIREADER_EXCEPTION_NONE);
    }

    /**
    *  @brief erase all items with the given name.
    */
    int erase(const std::string &section, const std::string &itemName)
    {
        const auto it = ini_content.find(section);
        if(it == ini_content.end())
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);

        return it->second.erase(itemName);
    }

    /**
    *  @brief erase all items with the given name.
    */
    int erase(const std::string &itemName)
    {
        return !current_section.empty() ? erase(current_section, itemName) : -1;
    }

    /**
    *  @brief erase the first item with the given name.
    */
    int erase_first(const std::string &section, const std::string &itemName)
    {
        string_multimap &mapTemp = ini_content.at(section);
        auto iter = mapTemp.find(itemName);
        if(iter != mapTemp.end())
        {
            mapTemp.erase(iter);
            return save_error_and_return(INIREADER_EXCEPTION_NONE);
        }
        else
        {
            return save_error_and_return(INIREADER_EXCEPTION_NOTEXIST);
        }
    }

    /**
    *  @brief erase the first item with the given name.
    */
    int erase_first(const std::string &itemName)
    {
        return !current_section.empty() ? erase_first(current_section, itemName) : -1;
    }

    /**
    *  @brief erase all items in the given section.
    */
    void erase_section(const std::string &section)
    {
        const auto it = ini_content.find(section);
        if(it != ini_content.end())
            it->second.clear();
    }

    /**
    *  @brief erase all items in current section.
    */
    void erase_section()
    {
        if(!current_section.empty())
            erase_section(current_section);
    }

    /**
    *  @brief Remove a section from INI.
    */
    void remove_section(const std::string &section)
    {
        if(!ini_content.erase(section))
            return;
        section_order.erase(std::find(section_order.begin(), section_order.end(), section));
    }

    /**
    *  @brief Remove current section from INI.
    */
    void remove_section()
    {
        if(!current_section.empty())
            remove_section(current_section);
    }

    /**
    *  @brief Export the whole INI data structure into a string.
    */
    std::string to_string(
        std::size_t max_output_bytes = std::numeric_limits<std::size_t>::max())
    {
        if(!parsed)
            return "";

        if(max_output_bytes == std::numeric_limits<std::size_t>::max())
        {
            std::string content;
            write_to(content);
            return content;
        }

        BoundedOutputSink content(max_output_bytes);
        write_to(content);
        return content.release();
    }

    /**
    *  @brief Export the whole INI data structure into a file.
    */
    int to_file(const std::string &filePath)
    {
        return fileWrite(filePath, to_string(), true);
    }
};

#endif // INI_READER_H_INCLUDED
