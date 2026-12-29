-- The "SGD · …" profiles placed the signature beside the signature block of the first templates; it goes where
-- the guides mark it: the default position (0,0), top right. Only profiles that still have the original values.
UPDATE signing_profiles p
   SET stamp_x = 0, stamp_y = 0, updated_at = NOW()
  FROM (VALUES
    ('SGD · Carta', 0.6904, 0.4157),
    ('SGD · Informe', 0.7274, 0.6307),
    ('SGD · Informe técnico', 0.7274, 0.7151),
    ('SGD · Memorándum', 0.7274, 0.6687),
    ('SGD · Memorándum múltiple', 0.7274, 0.677),
    ('SGD · Oficio', 0.6904, 0.3765),
    ('SGD · Oficio múltiple', 0.7274, 0.7032),
    ('SGD · Proveído', 0.7274, 0.6687),
    ('SGD · Solicitud', 0.6972, 0.5416)
  ) AS old (name, x, y)
 WHERE p.name = old.name AND p.stamp_style = 'firma'
   AND abs(p.stamp_x - old.x) < 0.00005 AND abs(p.stamp_y - old.y) < 0.00005;
