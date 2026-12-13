//
//  MimeDate.swift
//
//
//  Created by Hugh Bellamy on 13/12/2026.
//

import Foundation

/// [RFC 5322] 3.3 Date and time, with the obsolete forms of 4.3: two-digit years, named zones, and comments.
internal enum MimeDate {
    /// Parses "[day-of-week ,] day month year hour:minute[:second] zone". Nil if it cannot be read.
    static func parse(_ value: String) -> Date? {
        // Comments and commas are separators; the day of the week is not needed.
        var cleaned = ""
        var depth = 0
        for character in value {
            if character == "(" {
                depth += 1
            } else if character == ")" && depth > 0 {
                depth -= 1
            } else if depth == 0 {
                cleaned.append(character == "," ? " " : character)
            }
        }

        var tokens = cleaned.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" || $0 == "\n" }).map(String.init)
        if let first = tokens.first, first.count >= 3, MimeDate.dayNames.contains(first.prefix(3).lowercased()) {
            tokens.removeFirst()
        }
        guard tokens.count >= 4 else {
            return nil
        }

        // day month year, or (as some writers do) month day year.
        var day: Int
        var monthIndex: Int
        if let parsedDay = Int(tokens[0]), let month = month(tokens[1]) {
            day = parsedDay
            monthIndex = month
        } else if let month = month(tokens[0]), let parsedDay = Int(tokens[1]) {
            day = parsedDay
            monthIndex = month
        } else {
            return nil
        }
        guard var year = Int(tokens[2]), (1...31).contains(day) else {
            return nil
        }
        // 4.3 Two-digit years are 1950-2049, and three-digit years add 1900.
        if tokens[2].count == 2 {
            year += year < 50 ? 2000 : 1900
        } else if tokens[2].count == 3 {
            year += 1900
        }

        let time = tokens[3].split(separator: ":", omittingEmptySubsequences: false).map { Int($0) }
        guard time.count >= 2, time.count <= 3, !time.contains(where: { $0 == nil }) else {
            return nil
        }
        let hour = time[0]!, minute = time[1]!, second = time.count == 3 ? time[2]! : 0
        guard (0...23).contains(hour), (0...59).contains(minute), (0...60).contains(second) else {
            return nil
        }

        let offset = tokens.count > 4 ? zoneOffset(tokens[4]) : 0
        guard let zone = offset else {
            return nil
        }

        var components = DateComponents()
        components.year = year
        components.month = monthIndex
        components.day = day
        components.hour = hour
        components.minute = minute
        components.second = min(second, 59)
        guard let date = calendar.date(from: components) else {
            return nil
        }

        return date.addingTimeInterval(TimeInterval(-zone))
    }

    private static let calendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar
    }()

    private static let dayNames: Set<String> = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    private static let monthNames = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]

    private static func month(_ token: String) -> Int? {
        guard token.count >= 3 else {
            return nil
        }

        return monthNames.firstIndex(of: token.prefix(3).lowercased()).map { $0 + 1 }
    }

    /// The zone's offset from UTC in seconds: "+hhmm" or "-hhmm", or an obsolete name. Unknown names are UTC (4.3).
    private static func zoneOffset(_ token: String) -> Int? {
        if let sign = token.first, sign == "+" || sign == "-" {
            let digits = token.dropFirst()
            guard digits.count == 4, let value = Int(digits) else {
                return nil
            }

            let seconds = (value / 100) * 3600 + (value % 100) * 60
            return sign == "-" ? -seconds : seconds
        }

        switch token.uppercased() {
        case "EDT": return -4 * 3600
        case "EST", "CDT": return -5 * 3600
        case "CST", "MDT": return -6 * 3600
        case "MST", "PDT": return -7 * 3600
        case "PST": return -8 * 3600
        default: return 0
        }
    }
}
