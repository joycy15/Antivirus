using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using Antivirus.Core;

namespace Antivirus.UI.Converters;

/// <summary>ThreatLevel -> couleur. ConverterParameter="bg" donne la version translucide (fond de pastille).</summary>
public class LevelBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var level = value is ThreatLevel l ? l : ThreatLevel.Faible;
        var hex = level switch
        {
            ThreatLevel.Critique => "#F0558A",
            ThreatLevel.Eleve => "#F5B942",
            ThreatLevel.Moyen => "#6C86FF",
            _ => "#2DE0B9"
        };
        var c = (Color)ColorConverter.ConvertFromString(hex);
        var alpha = parameter as string == "bg" ? (byte)0x33 : (byte)0xFF;
        var brush = new SolidColorBrush(Color.FromArgb(alpha, c.R, c.G, c.B));
        brush.Freeze();
        return brush;
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public class LevelLabelConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is ThreatLevel l ? Services.Formatters.LevelLabel(l) : "";
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is true ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public class InverseBooleanConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => value is not true;
}
