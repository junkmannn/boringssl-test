#include <win/str_conv.h>

#include <string> // std::string, std::wstring
#include <string_view> // std::string_view, std::wstring_view
#include <windows.h>

std::wstring win::str_conv::u8_string_to_u16_wstring(std::string_view u8) {
	// MultiByteToWideChar doesn't support a cbMultiByte of 0.
	if (u8.empty()) {
		return L"";
	}

	int u16_len = MultiByteToWideChar(CP_UTF8, 0, u8.data(), (int)u8.size(), nullptr, 0);

	// MultiByteToWideChar failed. It should never happen, which is why we fail silently.
	if (u16_len == 0) {
		return L"";
	}

	std::wstring u16(u16_len, L'\0');

	MultiByteToWideChar(CP_UTF8, 0, u8.data(), (int)u8.size(), u16.data(), (int)u16.size());

	return u16;
}

std::string win::str_conv::u16_wstring_to_u8_string(std::wstring_view u16) {
	// WideCharToMultiByte doesn't support a cchWideChar of 0.
	if (u16.empty()) {
		return "";
	}

	int u8_len =
		WideCharToMultiByte(CP_UTF8, 0, u16.data(), (int)u16.size(), nullptr, 0, nullptr, nullptr);

	// WideCharToMultiByte failed. It should never happen, which is why we fail silently.
	if (u8_len == 0) {
		return "";
	}

	std::string u8(u8_len, '\0');

	WideCharToMultiByte(CP_UTF8, 0, u16.data(), (int)u16.size(),
		u8.data(), (int)u8.size(), nullptr, nullptr);

	return u8;
}
