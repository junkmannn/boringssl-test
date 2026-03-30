#pragma once

#include <string> // std::string, std::wstring
#include <string_view> // std::string_view, std::wstring_view

namespace win::str_conv {

std::wstring u8_string_to_u16_wstring(std::string_view u8);
std::string u16_wstring_to_u8_string(std::wstring_view u16);

}
