#pragma once

#include <functional> // std::function
#include <utility> // std::move()

namespace utils {

template<typename T>
std::function<T> move_and_empty_fn(std::function<T>& fn);

}

template<typename T>
std::function<T> utils::move_and_empty_fn(std::function<T>& fn) {
	std::function<T> rv = std::move(fn);
	fn = std::function<T>();
	return rv;
}
